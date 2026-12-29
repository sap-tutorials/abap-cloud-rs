//! Shared test fixtures and HTTP helpers for live SAP HANA & PostgreSQL integration tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use abap_cloud_hir::{ExternalColumnDef, ExternalTableDef, SourceFileInput};
use abap_cloud_serve::server::{ServeConfig, start_server};

static TABLE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a collision-free uppercase ABAP/SQL table prefix (`ZLT<hex>_<seq>`, <= 16 chars)
/// so parallel or repeated live runs never clash in a shared HANA HDI container or Postgres schema.
pub fn unique_table_prefix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TABLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = ((nanos as u64) ^ u64::from(std::process::id())) & 0xFFFF_FFFF;
    format!("ZLT{stamp:08X}_{seq}")
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: String,
    pub body: String,
}

pub fn send_http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    raw.push_str(body);

    let mut stream = TcpStream::connect(addr).expect("connect to abap-cloud-serve");
    stream
        .write_all(raw.as_bytes())
        .expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read HTTP response");

    let (head, resp_body) = response
        .split_once("\r\n\r\n")
        .unwrap_or((response.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    HttpResponse {
        status,
        headers: head.to_string(),
        body: resp_body.to_string(),
    }
}

/// Target storage backend selection for shared end-to-end harnesses.
#[derive(Debug, Clone)]
pub enum BackendTarget {
    Hana(String),
    Postgres(String),
    Sqlite(PathBuf),
}

impl BackendTarget {
    pub fn expected_name(&self) -> &'static str {
        match self {
            Self::Hana(_) => "hana",
            Self::Postgres(_) => "postgres",
            Self::Sqlite(_) => "sqlite",
        }
    }

    pub fn to_serve_config(
        &self,
        files: Vec<SourceFileInput>,
        extra_tables: Vec<ExternalTableDef>,
        initial_data: HashMap<String, Vec<serde_json::Value>>,
    ) -> ServeConfig {
        let (sqlite_path, hana_url, postgres_url) = match self {
            Self::Hana(u) => (None, Some(u.clone()), None),
            Self::Postgres(u) => (None, None, Some(u.clone())),
            Self::Sqlite(p) => (Some(p.clone()), None, None),
        };
        ServeConfig {
            files,
            extra_tables,
            initial_data,
            persist_path: None,
            sqlite_path,
            hana_url,
            postgres_url,
            http_class: None,
            max_fuel: 250_000,
            seed_dmo: false,
            workers: 2,
            allow_outbound: Vec::new(),
            destinations: HashMap::new(),
        }
    }
}

pub fn col(name: &str, col_type: &str) -> ExternalColumnDef {
    ExternalColumnDef {
        name: name.into(),
        external_name: Some(name.to_ascii_lowercase()),
        col_type: col_type.into(),
        length: None,
        decimals: None,
        key: false,
    }
}

pub fn key_col(name: &str, col_type: &str, length: Option<usize>) -> ExternalColumnDef {
    ExternalColumnDef {
        name: name.into(),
        external_name: Some(name.to_ascii_lowercase()),
        col_type: col_type.into(),
        length,
        decimals: None,
        key: true,
    }
}

pub fn dec_col(name: &str, length: usize, decimals: u8) -> ExternalColumnDef {
    ExternalColumnDef {
        name: name.into(),
        external_name: Some(name.to_ascii_lowercase()),
        col_type: "decimal".into(),
        length: Some(length),
        decimals: Some(decimals),
        key: false,
    }
}

/// Build the comprehensive schema covering `NVARCHAR`, `DECIMAL` (15 & 19 digits),
/// `INTEGER` (`INT4` & `INT8`), `BOOLEAN`, `Date` (`d`), `Time` (`t`), and composite `PRIMARY KEY`.
pub fn ledger_table_def(table_name: &str) -> ExternalTableDef {
    ExternalTableDef {
        name: table_name.into(),
        external_name: None,
        key_fields: vec!["TENANT_ID".into(), "DOC_ID".into()],
        columns: vec![
            key_col("TENANT_ID", "char", Some(4)),
            key_col("DOC_ID", "char", Some(16)),
            col("QTY", "int4"),
            col("BIG_SEQ", "int8"),
            dec_col("AMOUNT", 8, 2),
            dec_col("HIGH_PREC", 10, 4),
            col("DOC_DATE", "date"),
            col("DOC_TIME", "time"),
            col("ACTIVE", "bool"),
        ],
    }
}

/// End-to-end ABAP Cloud VM <-> DB round-trip across a server restart for:
/// - `TYPE p` (`DECIMAL` / `NUMERIC`) standard and >15-digit precision
/// - `TYPE d` (`Date`) + Gregorian arithmetic
/// - `TYPE t` (`Time`) + second arithmetic
/// - `TYPE i` / `INT8` / `abap_bool`
/// - Composite `PRIMARY KEY`
pub fn run_decimal_date_time_round_trip(
    target: &BackendTarget,
    table_name: &str,
    check_high_precision_decimal: bool,
) {
    let table_def = ledger_table_def(table_name);
    let t_low = table_name.to_ascii_lowercase();
    let high_prec_check = if check_high_precision_decimal {
        r#"
    DATA lv_exp_hi1 TYPE p LENGTH 10 DECIMALS 4 VALUE '12345678901234.5678'.
    DATA lv_exp_hi2 TYPE p LENGTH 10 DECIMALS 4 VALUE '-98765432109876.5432'.
    IF ls_1-high_prec <> lv_exp_hi1.
      rv_result = |FAIL:hi1:{ ls_1-high_prec }|.
      RETURN.
    ENDIF.
    IF ls_2-high_prec <> lv_exp_hi2.
      rv_result = |FAIL:hi2:{ ls_2-high_prec }|.
      RETURN.
    ENDIF.
"#
    } else {
        ""
    };

    let abap = format!(
        r#"
CLASS zcl_live_types DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS write_entries RETURNING VALUE(rv_ok) TYPE string.
    CLASS-METHODS verify_entries RETURNING VALUE(rv_result) TYPE string.
ENDCLASS.

CLASS zcl_live_types IMPLEMENTATION.
  METHOD write_entries.
    DATA ls_1 TYPE {t_low}.
    ls_1-tenant_id = '0100'.
    ls_1-doc_id    = 'DOC-001'.
    ls_1-qty       = 7.
    ls_1-big_seq   = 9000000001.
    DATA lv_a TYPE p LENGTH 8 DECIMALS 2 VALUE '0.10'.
    DATA lv_b TYPE p LENGTH 8 DECIMALS 2 VALUE '0.20'.
    DATA lv_base TYPE p LENGTH 8 DECIMALS 2 VALUE '19.69'.
    ls_1-amount    = lv_base + lv_a + lv_b.
    ls_1-high_prec = '12345678901234.5678'.
    DATA lv_d TYPE d VALUE '20261229'.
    ls_1-doc_date  = lv_d + 3.
    DATA lv_t TYPE t VALUE '143005'.
    ls_1-doc_time  = lv_t + 75.
    ls_1-active    = abap_true.
    INSERT {t_low} FROM @ls_1.

    DATA ls_2 TYPE {t_low}.
    ls_2-tenant_id = '0100'.
    ls_2-doc_id    = 'DOC-002'.
    ls_2-qty       = -3.
    ls_2-big_seq   = -42.
    ls_2-amount    = '-42.50'.
    ls_2-high_prec = '-98765432109876.5432'.
    ls_2-doc_date  = '20260228'.
    ls_2-doc_time  = '000000'.
    ls_2-active    = abap_false.
    INSERT {t_low} FROM @ls_2.

    rv_ok = 'WRITTEN'.
  ENDMETHOD.

  METHOD verify_entries.
    SELECT * FROM {t_low}
      WHERE tenant_id = '0100'
      ORDER BY doc_id
      INTO TABLE @DATA(lt_rows).

    IF lines( lt_rows ) <> 2.
      rv_result = |FAIL:count:{{ lines( lt_rows ) }}|.
      RETURN.
    ENDIF.

    DATA(ls_1) = lt_rows[ 1 ].
    DATA(ls_2) = lt_rows[ 2 ].

    DATA lv_exp_amt1 TYPE p LENGTH 8 DECIMALS 2 VALUE '19.99'.
    DATA lv_exp_amt2 TYPE p LENGTH 8 DECIMALS 2 VALUE '-42.50'.

    IF ls_1-amount <> lv_exp_amt1.
      rv_result = |FAIL:amt1:{{ ls_1-amount }}|.
      RETURN.
    ENDIF.
    IF ls_2-amount <> lv_exp_amt2.
      rv_result = |FAIL:amt2:{{ ls_2-amount }}|.
      RETURN.
    ENDIF.
    {high_prec_check}
    IF ls_1-doc_date <> '20270101' OR ls_1-doc_time <> '143120'.
      rv_result = |FAIL:dt1:{{ ls_1-doc_date }}:{{ ls_1-doc_time }}|.
      RETURN.
    ENDIF.
    IF ls_2-doc_date <> '20260228' OR ls_2-doc_time <> '000000'.
      rv_result = |FAIL:dt2:{{ ls_2-doc_date }}:{{ ls_2-doc_time }}|.
      RETURN.
    ENDIF.
    IF ls_1-qty <> 7 OR ls_1-big_seq <> 9000000001 OR ls_1-active <> abap_true.
      rv_result = |FAIL:row1:{{ ls_1-qty }}:{{ ls_1-big_seq }}|.
      RETURN.
    ENDIF.
    IF ls_2-qty <> -3 OR ls_2-big_seq <> -42 OR ls_2-active <> abap_false.
      rv_result = |FAIL:row2:{{ ls_2-qty }}:{{ ls_2-big_seq }}|.
      RETURN.
    ENDIF.

    rv_result = |OK\|{{ ls_1-amount }}\|{{ ls_1-doc_date }}\|{{ ls_1-doc_time }}\|{{ ls_2-amount }}\|{{ ls_2-doc_date }}\|{{ ls_2-doc_time }}|.
  ENDMETHOD.
ENDCLASS.
"#
    );

    let files = vec![SourceFileInput {
        name: "zcl_live_types.clas.abap".into(),
        content: abap,
    }];

    // Server instance 1: write typed ABAP rows to the database
    {
        let srv1 = start_server(
            "127.0.0.1:0",
            target.to_serve_config(files.clone(), vec![table_def.clone()], HashMap::new()),
        )
        .expect("start server 1");

        let health = send_http(srv1.addr, "GET", "/_health", &[], "");
        assert_eq!(health.status, 200, "{}", health.body);
        assert!(
            health
                .body
                .contains(&format!(r#""storage":"{}""#, target.expected_name())),
            "{}",
            health.body
        );

        let write_res = send_http(
            srv1.addr,
            "POST",
            "/_rpc/zcl_live_types/write_entries",
            &[("Content-Type", "application/json")],
            "{}",
        );
        assert_eq!(write_res.status, 200, "{}", write_res.body);
        assert!(
            write_res.body.contains(r#""returning":"WRITTEN""#),
            "{}",
            write_res.body
        );
        srv1.stop();
    }

    // Server instance 2: cold restart with empty initial_data -> read & verify in ABAP VM
    {
        let srv2 = start_server(
            "127.0.0.1:0",
            target.to_serve_config(files, vec![table_def], HashMap::new()),
        )
        .expect("start server 2");

        let verify = send_http(
            srv2.addr,
            "POST",
            "/_rpc/zcl_live_types/verify_entries",
            &[("Content-Type", "application/json")],
            "{}",
        );
        assert_eq!(verify.status, 200, "{}", verify.body);
        let parsed: serde_json::Value = serde_json::from_str(&verify.body).expect("JSON RPC body");
        assert_eq!(parsed["ok"], serde_json::json!(true), "{}", verify.body);
        assert_eq!(
            parsed["returning"],
            serde_json::json!("OK|19.99|20270101|143120|-42.50|20260228|000000"),
            "{}",
            verify.body
        );
        srv2.stop();
    }
}

/// End-to-end live OData V4 (`SRVD` + Managed RAP + `DCL` + `$expand` + `$batch`)
/// persistence test across server restarts.
pub fn run_odata_v4_restart_persistence(
    target: &BackendTarget,
    orders_table_name: &str,
    items_table_name: &str,
) {
    let ord_low = orders_table_name.to_ascii_lowercase();
    let itm_low = items_table_name.to_ascii_lowercase();

    let orders_table = ExternalTableDef {
        name: orders_table_name.into(),
        external_name: None,
        key_fields: vec!["ORDER_ID".into()],
        columns: vec![
            key_col("ORDER_ID", "char", Some(10)),
            col("OWNER", "string"),
            col("ORDER_DATE", "date"),
            dec_col("TOTAL_AMOUNT", 8, 2),
            ExternalColumnDef {
                name: "STATUS".into(),
                external_name: Some("status".into()),
                col_type: "char".into(),
                length: Some(1),
                decimals: None,
                key: false,
            },
            col("DESCRIPTION", "string"),
        ],
    };

    let items_table = ExternalTableDef {
        name: items_table_name.into(),
        external_name: None,
        key_fields: vec!["ORDER_ID".into(), "ITEM_NO".into()],
        columns: vec![
            key_col("ORDER_ID", "char", Some(10)),
            key_col("ITEM_NO", "char", Some(4)),
            col("PRODUCT", "string"),
            dec_col("LINE_AMOUNT", 8, 2),
        ],
    };

    let files = vec![
        SourceFileInput {
            name: "zi_live_item.ddls.asddls".into(),
            content: format!(
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Live_Item as select from {itm_low} {{
  key order_id    as OrderId,
  key item_no     as ItemNo,
      product     as Product,
      line_amount as LineAmount
}}
"#
            ),
        },
        SourceFileInput {
            name: "zi_live_item.bdef.asbdef".into(),
            content: format!(
                r#"
managed;
strict ( 2 );

define behavior for ZI_Live_Item alias LiveItem
persistent table {itm_low}
lock master
{{
  create;
  update;
  delete;
  mapping for {itm_low}
  {{
    OrderId    = order_id;
    ItemNo     = item_no;
    Product    = product;
    LineAmount = line_amount;
  }}
}}
"#
            ),
        },
        SourceFileInput {
            name: "zi_live_order.ddls.asddls".into(),
            content: format!(
                r#"
@AccessControl.authorizationCheck: #CHECK
define root view entity ZI_Live_Order
  as select from {ord_low}
  association [0..*] to ZI_Live_Item as _Items on $projection.OrderId = _Items.OrderId
{{
  key order_id     as OrderId,
      owner        as Owner,
      order_date   as OrderDate,
      total_amount as TotalAmount,
      status       as Status,
      description  as Description,
      _Items
}}
"#
            ),
        },
        SourceFileInput {
            name: "zi_live_order.bdef.asbdef".into(),
            content: format!(
                r#"
managed implementation in class zbp_i_live_order unique;
strict ( 2 );

define behavior for ZI_Live_Order alias LiveOrder
persistent table {ord_low}
lock master
{{
  create;
  update;
  delete;
  action approveOrder result [1] $self;
  determination setDefaultStatus on modify {{ create; }}
  validation validateAmount on save {{ create; update; field TotalAmount; }}
  mapping for {ord_low}
  {{
    OrderId     = order_id;
    Owner       = owner;
    OrderDate   = order_date;
    TotalAmount = total_amount;
    Status      = status;
    Description = description;
  }}
}}
"#
            ),
        },
        SourceFileInput {
            name: "zbp_i_live_order.clas.abap".into(),
            content: r#"
CLASS zbp_i_live_order DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_live_order.
ENDCLASS.
CLASS zbp_i_live_order IMPLEMENTATION.
ENDCLASS.

CLASS lhc_order DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS setDefaultStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR LiveOrder~setDefaultStatus.
    METHODS validateAmount FOR VALIDATE ON SAVE
      IMPORTING keys FOR LiveOrder~validateAmount.
    METHODS approveOrder FOR MODIFY
      IMPORTING keys FOR ACTION LiveOrder~approveOrder RESULT result.
ENDCLASS.

CLASS lhc_order IMPLEMENTATION.
  METHOD setDefaultStatus.
    READ ENTITIES OF zi_live_order IN LOCAL MODE
      ENTITY LiveOrder FIELDS ( Status ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_orders).
    MODIFY ENTITIES OF zi_live_order IN LOCAL MODE
      ENTITY LiveOrder UPDATE FIELDS ( Status )
      WITH VALUE #( FOR ls IN lt_orders ( %tky = ls-%tky Status = 'O' ) ).
  ENDMETHOD.

  METHOD validateAmount.
    READ ENTITIES OF zi_live_order IN LOCAL MODE
      ENTITY LiveOrder FIELDS ( TotalAmount ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_orders).
    LOOP AT lt_orders INTO DATA(ls_o).
      IF ls_o-TotalAmount <= 0.
        APPEND VALUE #( %tky = ls_o-%tky ) TO failed-liveorder.
        APPEND VALUE #( %tky = ls_o-%tky
                        %msg = new_message_with_text( text = `Amount must be positive` ) )
               TO reported-liveorder.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD approveOrder.
    MODIFY ENTITIES OF zi_live_order IN LOCAL MODE
      ENTITY LiveOrder UPDATE FIELDS ( Status )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky Status = 'A' ) ).
    READ ENTITIES OF zi_live_order IN LOCAL MODE
      ENTITY LiveOrder ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(lt_updated).
    result = VALUE #( FOR ls IN lt_updated ( %tky = ls-%tky %param = ls ) ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_live_order.dcls.asdcls".into(),
            content: r#"
@MappingRole: true
define role ZI_Live_Order_Role {
  grant select on ZI_Live_Order
    where Owner = aspect user or ( Status ) = aspect pfcg_auth( ZLIVE_ORD, STATUS, ACTVT = '03' );
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zui_live_order_o4.srvd.assrvd".into(),
            content: r#"
@EndUserText.label: 'Live Orders OData V4'
define service ZUI_LiveOrder_O4 {
  expose ZI_Live_Order as Orders;
  expose ZI_Live_Item as Items;
}
"#
            .into(),
        },
    ];

    let tables = vec![orders_table, items_table];

    // ─── Server Instance 1: metadata, RAP validation, create, action, $batch writes ───
    {
        let srv1 = start_server(
            "127.0.0.1:0",
            target.to_serve_config(files.clone(), tables.clone(), HashMap::new()),
        )
        .expect("start OData server 1");

        // 1. $metadata exposes EntitySets + NavigationProperty for $expand
        let meta = send_http(
            srv1.addr,
            "GET",
            "/odata/v4/ZUI_LiveOrder_O4/$metadata",
            &[],
            "",
        );
        assert_eq!(meta.status, 200, "{}", meta.body);
        assert!(
            meta.headers.contains("OData-Version: 4.0"),
            "{}",
            meta.headers
        );
        assert!(
            meta.body.contains(r#"<EntitySet Name="Orders""#),
            "{}",
            meta.body
        );
        assert!(
            meta.body.contains(r#"<NavigationProperty Name="_ITEMS""#),
            "{}",
            meta.body
        );

        // 2. Managed RAP validation rejects negative amount -> 400
        let bad_post = send_http(
            srv1.addr,
            "POST",
            "/odata/v4/ZUI_LiveOrder_O4/Orders",
            &[("Content-Type", "application/json"), ("X-User", "ALICE")],
            &serde_json::json!({
                "orderId": "ORD-BAD",
                "owner": "ALICE",
                "orderDate": "2026-12-29",
                "totalAmount": -10.0,
                "description": "Should fail"
            })
            .to_string(),
        );
        assert_eq!(bad_post.status, 400, "{}", bad_post.body);
        assert!(
            bad_post.body.contains("Amount must be positive"),
            "{}",
            bad_post.body
        );

        // 3. Valid Managed RAP POST triggers setDefaultStatus ('O') -> 201
        let create = send_http(
            srv1.addr,
            "POST",
            "/odata/v4/ZUI_LiveOrder_O4/Orders",
            &[("Content-Type", "application/json"), ("X-User", "ALICE")],
            &serde_json::json!({
                "orderId": "ORD-0001",
                "owner": "ALICE",
                "orderDate": "2026-12-29",
                "totalAmount": 249.95,
                "description": "Persisted Cloud Order"
            })
            .to_string(),
        );
        assert_eq!(create.status, 201, "{}", create.body);
        let created_json: serde_json::Value =
            serde_json::from_str(&create.body).expect("created order JSON");
        assert_eq!(created_json["status"], "O", "{}", create.body);

        // 4. Managed RAP bound action approves ORD-0001 ('O' -> 'A')
        let approve = send_http(
            srv1.addr,
            "POST",
            "/odata/v4/ZUI_LiveOrder_O4/Orders('ORD-0001')/approveOrder",
            &[("Content-Type", "application/json"), ("X-User", "ALICE")],
            "{}",
        );
        assert_eq!(approve.status, 200, "{}", approve.body);
        let approved_json: serde_json::Value =
            serde_json::from_str(&approve.body).expect("approved order JSON");
        assert_eq!(approved_json["status"], "A", "{}", approve.body);

        // 5. OData V4 JSON `$batch` creates BOB's order + 2 child items for ALICE's order
        let batch_write = send_http(
            srv1.addr,
            "POST",
            "/odata/v4/ZUI_LiveOrder_O4/$batch",
            &[("Content-Type", "application/json"), ("X-User", "BOB")],
            &serde_json::json!({
                "requests": [
                    {
                        "id": "ord2",
                        "method": "POST",
                        "url": "Orders",
                        "headers": { "Content-Type": "application/json" },
                        "body": {
                            "orderId": "ORD-0002",
                            "owner": "BOB",
                            "orderDate": "2026-12-30",
                            "totalAmount": 89.50,
                            "description": "Bob Private Order"
                        }
                    },
                    {
                        "id": "itm1",
                        "method": "POST",
                        "url": "Items",
                        "headers": { "Content-Type": "application/json" },
                        "body": {
                            "orderId": "ORD-0001",
                            "itemNo": "0010",
                            "product": "SAP HANA Cloud",
                            "lineAmount": 199.95
                        }
                    },
                    {
                        "id": "itm2",
                        "method": "POST",
                        "url": "Items",
                        "headers": { "Content-Type": "application/json" },
                        "body": {
                            "orderId": "ORD-0001",
                            "itemNo": "0020",
                            "product": "ABAP Cloud Toolkit",
                            "lineAmount": 50.00
                        }
                    }
                ]
            })
            .to_string(),
        );
        assert_eq!(batch_write.status, 200, "{}", batch_write.body);
        let bw_json: serde_json::Value =
            serde_json::from_str(&batch_write.body).expect("batch write response JSON");
        let bw_resps = bw_json["responses"].as_array().expect("responses array");
        assert_eq!(bw_resps.len(), 3, "{}", batch_write.body);
        assert!(
            bw_resps.iter().all(|r| r["status"] == 201),
            "{}",
            batch_write.body
        );

        srv1.stop();
    }

    // ─── Server Instance 2: cold restart -> verify DCL + $expand + $batch from DB ───
    {
        let srv2 = start_server(
            "127.0.0.1:0",
            target.to_serve_config(files, tables, HashMap::new()),
        )
        .expect("start OData server 2");

        // 1. ALICE sees ONLY ORD-0001 (DCL hides BOB's ORD-0002), with status 'A' & 2 expanded _Items
        let alice_res = send_http(
            srv2.addr,
            "GET",
            "/odata/v4/ZUI_LiveOrder_O4/Orders?$expand=_Items",
            &[("X-User", "ALICE")],
            "",
        );
        assert_eq!(alice_res.status, 200, "{}", alice_res.body);
        let alice_json: serde_json::Value =
            serde_json::from_str(&alice_res.body).expect("ALICE Orders JSON");
        let alice_rows = alice_json["value"].as_array().expect("value array");
        assert_eq!(alice_rows.len(), 1, "{}", alice_res.body);
        assert_eq!(alice_rows[0]["orderId"], "ORD-0001");
        assert_eq!(alice_rows[0]["status"], "A");
        assert_eq!(alice_rows[0]["orderDate"], "2026-12-29");
        assert_eq!(alice_rows[0]["totalAmount"], serde_json::json!(249.95));
        let expanded_items = alice_rows[0]["_Items"].as_array().expect("_Items expanded");
        assert_eq!(expanded_items.len(), 2, "{}", alice_res.body);

        // 2. Admin role via X-Roles sees BOTH persisted orders across owners
        let admin_res = send_http(
            srv2.addr,
            "GET",
            "/odata/v4/ZUI_LiveOrder_O4/Orders?$count=true&$orderby=OrderId%20asc",
            &[("X-User", "CHARLIE"), ("X-Roles", "ZLIVE_ORD:03")],
            "",
        );
        assert_eq!(admin_res.status, 200, "{}", admin_res.body);
        let admin_json: serde_json::Value =
            serde_json::from_str(&admin_res.body).expect("admin Orders JSON");
        assert_eq!(admin_json["@odata.count"], serde_json::json!(2));
        let admin_rows = admin_json["value"].as_array().expect("admin value array");
        assert_eq!(admin_rows.len(), 2);
        assert_eq!(admin_rows[0]["orderId"], "ORD-0001");
        assert_eq!(admin_rows[1]["orderId"], "ORD-0002");

        // 3. OData V4 JSON `$batch` read with `$expand` after restart
        let batch_read = send_http(
            srv2.addr,
            "POST",
            "/odata/v4/ZUI_LiveOrder_O4/$batch",
            &[("Content-Type", "application/json"), ("X-User", "ALICE")],
            &serde_json::json!({
                "requests": [
                    { "id": "q1", "method": "GET", "url": "Orders('ORD-0001')?$expand=_Items" },
                    { "id": "q2", "method": "GET", "url": "Items?$orderby=ItemNo%20asc" }
                ]
            })
            .to_string(),
        );
        assert_eq!(batch_read.status, 200, "{}", batch_read.body);
        let br_json: serde_json::Value =
            serde_json::from_str(&batch_read.body).expect("batch read JSON");
        let br_resps = br_json["responses"].as_array().expect("responses array");
        assert_eq!(br_resps.len(), 2);
        assert_eq!(br_resps[0]["status"], 200);
        assert_eq!(br_resps[0]["body"]["_Items"].as_array().unwrap().len(), 2);
        assert_eq!(br_resps[1]["status"], 200);
        assert_eq!(br_resps[1]["body"]["value"].as_array().unwrap().len(), 2);

        srv2.stop();
    }
}
