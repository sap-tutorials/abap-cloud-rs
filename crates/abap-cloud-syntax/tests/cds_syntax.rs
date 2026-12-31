//! Comprehensive clean-room 5-dialect ABAP CDS syntax test battery:
//! - DDLS (views, view entities, abstract entities, projections, parameters, joins, associations,
//!   compositions, path filters, CAST, CASE, WHERE/GROUP BY/HAVING/UNION/INTERSECT/EXCEPT, annotations)
//! - DDLX (annotate view / annotate entity, nested @UI objects & arrays)
//! - BDEF (managed/unmanaged/projection, draft, strict, numbering, fields, actions, factory actions,
//!   determinations, validations, associations, mappings, prepare)
//! - SRVD (multi-expose with aliases & namespaces)
//! - DCL (grants, boolean precedence, aspect user, pfcg_auth, inheriting conditions)
//! - Truncated-prefix lossless sweep across all 5 dialects

use abap_cloud_syntax::SourceText;
use abap_cloud_syntax::cds::ast::{AstNode, SourceFile};
use abap_cloud_syntax::cds::{Dialect, SyntaxKind as K, parse};

fn assert_clean_round_trip(code: &str, dialect: Dialect) -> SourceFile {
    let src = SourceText::from_normalized(code);
    let parsed = parse(&src, dialect);
    assert!(
        parsed.errors().is_empty(),
        "unexpected {dialect:?} errors: {:?}",
        parsed.errors()
    );
    assert_eq!(parsed.syntax().text().to_string(), code);
    SourceFile::cast(parsed.syntax()).expect("root is SourceFile")
}

fn assert_truncated_prefix_sweep(code: &str, dialect: Dialect) {
    for (byte_idx, _) in code.char_indices() {
        let prefix = &code[..byte_idx];
        let parsed = parse(&SourceText::from_normalized(prefix), dialect);
        assert_eq!(
            parsed.syntax().text().to_string(),
            prefix,
            "{dialect:?} lossless round-trip failed at byte {byte_idx}"
        );
    }
}

#[test]
fn ddls_full_view_entity_with_params_joins_assocs_case_cast_and_set_ops() {
    let code = "\
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Comprehensive Travel Analytics'
@Metadata.allowExtensions: true
define root view entity ZI_TRAVEL_ANALYTICS
  with parameters
    p_currency : abap.cuky,
    p_min_fare : abap.dec( 16, 2 )
  as select distinct from /dmo/travel as Travel
    inner join /dmo/agency as Agency
      on Travel.agency_id = Agency.agency_id
    left outer join /dmo/customer as Customer
      on Travel.customer_id = Customer.customer_id
  association [0..*] to /dmo/booking as _Booking
    on $projection.TravelId = _Booking.travel_id
  composition of exact one to many ZI_BOOKING_ITEM as _Items
{
  key Travel.travel_id                                                as TravelId,
      Agency.name                                                     as AgencyName,
      @Semantics.amount.currencyCode: 'CurrencyCode'
      cast( Travel.total_price as abap.dec( 16, 2 ) preserving type ) as TotalPrice,
      Travel.currency_code                                            as CurrencyCode,
      case
        when Travel.total_price >= 5000 then 'VIP'
        when Travel.total_price between 1000 and 4999 then 'PLUS'
        else 'STD'
      end                                                             as Tier,
      case Travel.status
        when 'B' then 'Booked'
        when 'X' then 'Cancelled'
        else 'Open'
      end                                                             as StatusText,
      _Booking[ 1: booking_status = 'B' ].carrier_id                  as FirstCarrier,
      $session.system_date                                            as Today,
      $parameters.p_currency                                          as TargetCurrency,
      count( distinct _Booking.booking_id )                           as BookingCount,
      currency_conversion(
        amount             => Travel.total_price,
        source_currency    => Travel.currency_code,
        target_currency    => :p_currency,
        exchange_rate_date => abap.dats'20261230'
      )                                                               as ConvertedPrice,
      _Booking,
      _Items
}
where ( Travel.total_price >= $parameters.p_min_fare
        and Travel.description is not null
        and Travel.status is not initial
        and Travel.currency_code in ( 'EUR', 'USD' )
        and Travel.description not like '%TEST%' escape '!' )
   or not Travel.agency_id = '000000'
group by Travel.travel_id, Agency.name, Travel.total_price, Travel.currency_code, Travel.status, _Booking.carrier_id
having sum( Travel.total_price ) > 0
union all
select from /dmo/travel as Travel2
{
  key Travel2.travel_id as TravelId,
      'Archived'        as AgencyName
}
where Travel2.status = 'X'
";
    let sf = assert_clean_round_trip(code, Dialect::Ddls);
    assert_eq!(sf.annotations().count(), 3);

    let def = sf.definitions().next().expect("ViewEntityDef");
    assert_eq!(def.kind(), K::ViewEntityDef);
    assert!(def.is_root());
    assert_eq!(def.name().as_deref(), Some("ZI_TRAVEL_ANALYTICS"));

    // Verify key clauses exist
    assert!(def.syntax().children().any(|n| n.kind() == K::ParamList));
    assert!(def.syntax().children().any(|n| n.kind() == K::SelectSource));
    assert_eq!(
        def.syntax()
            .children()
            .filter(|n| n.kind() == K::JoinClause)
            .count(),
        2
    );
    assert_eq!(def.associations().count(), 2);
    assert!(def.elements().count() >= 12);
    assert!(def.syntax().children().any(|n| n.kind() == K::WhereClause));
    assert!(
        def.syntax()
            .children()
            .any(|n| n.kind() == K::GroupByClause)
    );
    assert!(def.syntax().children().any(|n| n.kind() == K::HavingClause));
    assert!(def.syntax().children().any(|n| n.kind() == K::UnionClause));

    assert_truncated_prefix_sweep(code, Dialect::Ddls);
}

#[test]
fn ddls_projection_view_and_abstract_entity() {
    let proj = "\
@EndUserText.label: 'Travel Projection'
define root view entity ZC_TRAVEL
  provider contract transactional_query
  as projection on ZI_TRAVEL
{
  key TravelId,
      _Status._Text.Text as StatusText : localized,
      _Booking : redirected to composition child ZC_BOOKING,
      _Parent  : redirected to parent ZC_ROOT
}
";
    let sf_proj = assert_clean_round_trip(proj, Dialect::Ddls);
    let def_proj = sf_proj.definitions().next().unwrap();
    assert_eq!(def_proj.kind(), K::ViewEntityDef);
    assert!(
        def_proj
            .syntax()
            .children()
            .any(|n| n.kind() == K::ProjectionSource)
    );
    assert_eq!(def_proj.elements().count(), 4);

    let abs = "\
@EndUserText.label: 'Discount Parameter'
define abstract entity ZA_DISCOUNT_PARAM
{
  discount_percent : abap.int4;
  reason           : abap.char( 80 );
}
";
    let sf_abs = assert_clean_round_trip(abs, Dialect::Ddls);
    let def_abs = sf_abs.definitions().next().unwrap();
    assert_eq!(def_abs.kind(), K::AbstractEntityDef);
    assert_eq!(def_abs.name().as_deref(), Some("ZA_DISCOUNT_PARAM"));
    assert_eq!(def_abs.elements().count(), 2);
}

#[test]
fn ddlx_annotate_view_and_entity_with_nested_ui_annotations() {
    let code = "\
@Metadata.layer: #CUSTOMER
@UI: {
  headerInfo: {
    typeName: 'Travel',
    typeNamePlural: 'Travels',
    title: { type: #STANDARD, value: 'TravelId' }
  }
}
annotate entity ZC_TRAVEL with
{
  @UI.facet: [ { id: 'General', type: #IDENTIFICATION_REFERENCE, label: 'General', position: 10 } ]
  @UI: {
    lineItem: [ { position: 10, importance: #HIGH }, { type: #FOR_ACTION, dataAction: 'acceptTravel', label: 'Accept' } ],
    identification: [ { position: 10 } ],
    selectionField: [ { position: 10 } ]
  }
  TravelId;

  @UI.hidden: true
  LocalLastChangedAt;
}
";
    let sf = assert_clean_round_trip(code, Dialect::Ddlx);
    let def = sf.definitions().next().unwrap();
    assert_eq!(def.kind(), K::AnnotateDef);
    assert_eq!(def.name().as_deref(), Some("ZC_TRAVEL"));
    assert_eq!(def.elements().count(), 2);

    assert_truncated_prefix_sweep(code, Dialect::Ddlx);
}

#[test]
fn bdef_managed_draft_and_projection_conformance() {
    let managed = "\
managed implementation in class zbp_i_travel unique;
strict ( 2 );
with draft;

define behavior for ZI_TRAVEL alias Travel
persistent table /dmo/travel
draft table ztravel_d
lock master total etag LastChangedAt
authorization master ( global, instance )
early numbering
{
  create;
  update ( features : instance );
  delete ( features : instance );

  field ( readonly, numbering : managed ) TravelUUID;
  field ( mandatory ) AgencyId, CustomerId;

  action ( features : instance ) acceptTravel result [1] $self;
  action deductDiscount parameter ZA_DISCOUNT_PARAM result [1] $self;
  factory action copyTravel [1];
  internal action recalcTotalPrice;

  determination setStatusToOpen on modify { create; }
  validation validateDates on save { create; field BeginDate, EndDate; }

  draft action ( features : instance ) Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare {
    validation validateDates;
    determination setStatusToOpen;
  }

  association _Booking { create; with draft; }

  mapping for /dmo/travel
  {
    TravelId = travel_id;
    AgencyId = agency_id;
  }
}
";
    let sf = assert_clean_round_trip(managed, Dialect::Bdef);
    assert_eq!(sf.statements().count(), 3);
    let def = sf.definitions().next().unwrap();
    assert_eq!(def.kind(), K::BehaviorDef);
    assert_eq!(def.name().as_deref(), Some("ZI_TRAVEL"));
    assert_eq!(def.alias().as_deref(), Some("Travel"));

    let words: Vec<String> = def.statements().map(|s| s.words()).collect();
    assert!(words.iter().any(|w| w == "create"));
    assert!(words.iter().any(|w| w == "update"));
    assert!(words.iter().any(|w| w == "field"));
    assert!(words.iter().any(|w| w.starts_with("factory action")));
    assert!(
        words
            .iter()
            .any(|w| w.starts_with("draft determine action"))
    );
    assert!(words.iter().any(|w| w.starts_with("mapping for")));

    assert_truncated_prefix_sweep(managed, Dialect::Bdef);

    let projection = "\
projection;
strict ( 2 );
use draft;
define behavior for ZC_TRAVEL alias Travel
use etag
{
  use create;
  use update;
  use delete;
  use action Edit;
  use action acceptTravel;
  use association _Booking { create; with draft; }
}
";
    let sf_p = assert_clean_round_trip(projection, Dialect::Bdef);
    assert_eq!(sf_p.definitions().count(), 1);
    assert_truncated_prefix_sweep(projection, Dialect::Bdef);
}

#[test]
fn srvd_and_dcl_conformance_and_truncated_sweep() {
    let srvd = "\
@EndUserText.label: 'Travel OData V4 Service'
define service ZUI_TRAVEL_O4 {
  expose ZC_TRAVEL as Travel;
  expose /DMO/I_Agency as Agency;
  expose ZC_BOOKING;
}
";
    let sf_s = assert_clean_round_trip(srvd, Dialect::Srvd);
    let def_s = sf_s.definitions().next().unwrap();
    assert_eq!(def_s.kind(), K::ServiceDef);
    assert_eq!(def_s.name().as_deref(), Some("ZUI_TRAVEL_O4"));
    assert_truncated_prefix_sweep(srvd, Dialect::Srvd);

    let dcl = "\
@EndUserText.label: 'Travel Access Control'
@MappingRole: true
define role ZR_TRAVEL {
  grant select on ZI_TRAVEL
    where ( AgencyId ) = aspect pfcg_auth( ZAGENCY, AGENCY, ACTVT = '03' )
      and ( CreatedBy = aspect user or OverallStatus = 'A' )
      and inheriting conditions from entity ZI_BASE_TRAVEL;
}
";
    let sf_d = assert_clean_round_trip(dcl, Dialect::Dcl);
    let def_d = sf_d.definitions().next().unwrap();
    assert_eq!(def_d.kind(), K::RoleDef);
    assert_eq!(def_d.name().as_deref(), Some("ZR_TRAVEL"));
    assert_truncated_prefix_sweep(dcl, Dialect::Dcl);
}

#[test]
fn reports_cds_syntax_errors_losslessly() {
    let unclosed_comment = "/* unclosed block comment\ndefine view entity Z_BAD as select from /dmo/travel { key travel_id }";
    let p1 = parse(
        &SourceText::from_normalized(unclosed_comment),
        Dialect::Ddls,
    );
    assert!(
        p1.errors()
            .iter()
            .any(|e| e.message.contains("block comment"))
    );
    assert_eq!(p1.syntax().text().to_string(), unclosed_comment);

    let unclosed_brace = "define service ZUI_BAD {\n  expose ZC_TRAVEL as Travel;\n";
    let p2 = parse(&SourceText::from_normalized(unclosed_brace), Dialect::Srvd);
    assert!(p2.errors().iter().any(|e| e.message.contains('}')));
    assert_eq!(p2.syntax().text().to_string(), unclosed_brace);
}

#[test]
fn ddls_custom_entity_hierarchy_extend_table_scalar_functions_and_typed_literals() {
    let custom_entity = "\
@EndUserText.label: 'External Flight Query'
@ObjectModel.query.implementedBy: 'ABAP:ZCL_FLIGHT_PROVIDER'
define root custom entity ZCE_EXT_FLIGHT
  with parameters
    p_curr : abap.cuky
{
  key carrier_id    : abap.char( 3 );
  key connection_id : abap.numc( 4 );
      price         : abap.dec( 16, 2 );
      currency_code : abap.cuky;
      _Items        : composition [0..*] of ZCE_EXT_ITEM;
}
";
    let sf_ce = assert_clean_round_trip(custom_entity, Dialect::Ddls);
    let def_ce = sf_ce.definitions().next().expect("CustomEntityDef");
    assert_eq!(def_ce.kind(), K::CustomEntityDef);
    assert!(def_ce.is_root());
    assert_eq!(def_ce.name().as_deref(), Some("ZCE_EXT_FLIGHT"));
    assert_eq!(def_ce.elements().count(), 5);
    assert_truncated_prefix_sweep(custom_entity, Dialect::Ddls);

    let hierarchy = "\
@EndUserText.label: 'Org Chart Hierarchy'
define hierarchy ZI_EMP_HIER
  as parent child hierarchy (
    source ZI_EMP
    child to parent association _Manager
    start where ManagerId is initial
    siblings order by EmpId ascending
    orphans root
    cycles breakup
  )
{
  EmpId,
  ManagerId,
  EmpName,
  $node.hierarchy_rank        as HierarchyRank,
  $node.hierarchy_level       as HierarchyLevel,
  $node.hierarchy_parent_rank as HierarchyParentRank,
  $node.hierarchy_tree_size   as HierarchyTreeSize,
  $node.hierarchy_is_orphan   as HierarchyIsOrphan
}
";
    let sf_h = assert_clean_round_trip(hierarchy, Dialect::Ddls);
    let def_h = sf_h.definitions().next().expect("HierarchyDef");
    assert_eq!(def_h.kind(), K::HierarchyDef);
    assert_eq!(def_h.name().as_deref(), Some("ZI_EMP_HIER"));
    assert_eq!(def_h.elements().count(), 8);
    assert_truncated_prefix_sweep(hierarchy, Dialect::Ddls);

    let extend_view = "\
extend view entity ZI_TRAVEL with
  association [0..1] to /dmo/agency as _ExtAgency
    on $projection.AgencyId = _ExtAgency.agency_id
{
  Travel.description as ExtDescription,
  _ExtAgency.name    as ExtAgencyName,
  _ExtAgency
}
";
    let sf_ext = assert_clean_round_trip(extend_view, Dialect::Ddls);
    let def_ext = sf_ext.definitions().next().expect("ExtendViewDef");
    assert_eq!(def_ext.kind(), K::ExtendViewDef);
    assert_eq!(def_ext.name().as_deref(), Some("ZI_TRAVEL"));
    assert_eq!(def_ext.associations().count(), 1);
    assert_eq!(def_ext.elements().count(), 3);
    assert_truncated_prefix_sweep(extend_view, Dialect::Ddls);

    let table_fn = "\
@EndUserText.label: 'Flight Stats Table Function'
define table function ZTF_FLIGHT_STATS
  with parameters
    p_carr : abap.char( 3 )
returns {
  client     : abap.clnt;
  carrier_id : abap.char( 3 );
  total_fare : abap.dec( 16, 2 );
}
implemented by method zcl_flight_amdp=>get_stats;
";
    let sf_tf = assert_clean_round_trip(table_fn, Dialect::Ddls);
    let def_tf = sf_tf.definitions().next().expect("TableFunctionDef");
    assert_eq!(def_tf.kind(), K::TableFunctionDef);
    assert_eq!(def_tf.name().as_deref(), Some("ZTF_FLIGHT_STATS"));
    assert_eq!(def_tf.elements().count(), 3);
    assert_truncated_prefix_sweep(table_fn, Dialect::Ddls);

    let scalar_fn = "\
@EndUserText.label: 'Tax Scalar Function'
define scalar function ZSF_CALC_TAX
  with parameters
    p_amount : abap.dec( 16, 2 ),
    p_rate   : abap.dec( 5, 2 )
  returns abap.dec( 16, 2 );
";
    let sf_sf = assert_clean_round_trip(scalar_fn, Dialect::Ddls);
    let def_sf = sf_sf.definitions().next().expect("ScalarFunctionDef");
    assert_eq!(def_sf.kind(), K::ScalarFunctionDef);
    assert_eq!(def_sf.name().as_deref(), Some("ZSF_CALC_TAX"));
    assert_truncated_prefix_sweep(scalar_fn, Dialect::Ddls);

    let typed_lits = "\
define view entity ZI_TYPED_LITS
  as select from /dmo/carrier
  cross join /dmo/agency
{
  key /dmo/carrier.carrier_id        as CarrierId,
      abap.char'X'                   as FlagChar,
      abap.int4'42'                  as AnswerInt,
      abap.dec(10,2)'12.34'          as PriceDec,
      abap.dats'20261231'            as YearEnd,
      abap.curr'EUR'                 as CurrLit,
      abap.unit'KG'                  as UnitLit,
      abap.sstring'abc'              as ShortStr,
      abap.fltp'1.5'                 as FloatLit,
      abap.decfloat34'0.1'           as DecFlt,
      @ObjectModel.virtualElementCalculatedBy: 'ABAP:ZCL_CALC'
      virtual ComputedScore          : abap.int4
}
";
    let sf_tl = assert_clean_round_trip(typed_lits, Dialect::Ddls);
    let def_tl = sf_tl.definitions().next().expect("ViewEntityDef");
    assert_eq!(def_tl.kind(), K::ViewEntityDef);
    assert_eq!(def_tl.elements().count(), 11);
    assert_truncated_prefix_sweep(typed_lits, Dialect::Ddls);
}

#[test]
fn ddls_table_entity_define_type_wildcards_windows_localized_default_filter_and_extensions() {
    let table_entity = "\
@EndUserText.label: 'Travel Table Entity'
define root table entity ZTE_TRAVEL
{
  key travel_id     : abap.numc( 8 ) not null;
      agency_id     : /dmo/agency_id;
      total_price   : abap.curr( 16, 2 );
      currency_code : abap.cuky;
      _Booking      : composition of exact one to many ZTE_BOOKING;
      _Agency       : association to exact one /DMO/I_Agency
                        on $projection.agency_id = _Agency.AgencyID
                        with default filter _Agency.CountryCode = 'DE';
}
";
    let sf_te = assert_clean_round_trip(table_entity, Dialect::Ddls);
    let def_te = sf_te.definitions().next().expect("TableEntityDef");
    assert_eq!(def_te.kind(), K::TableEntityDef);
    assert!(def_te.is_root());
    assert_eq!(def_te.name().as_deref(), Some("ZTE_TRAVEL"));
    assert_eq!(def_te.elements().count(), 6);
    assert_eq!(def_te.associations().count(), 2);
    assert_truncated_prefix_sweep(table_entity, Dialect::Ddls);

    let cds_types = "\
@EndUserText.label: 'Simple Name'
define type ZTY_NAME : abap.char( 40 );

@EndUserText.label: 'Travel Status'
define type ZTY_STATUS : abap.char( 1 ) enum {
  @EndUserText.label: 'Open'
  Open     = initial;
  Accepted = 'A';
  Rejected = 'X';
}

@EndUserText.label: 'Address'
define type ZTY_ADDR {
  street : abap.char( 60 );
  city   : abap.char( 40 );
  status : ZTY_STATUS;
}
";
    let sf_ty = assert_clean_round_trip(cds_types, Dialect::Ddls);
    let ty_defs: Vec<_> = sf_ty.definitions().collect();
    assert_eq!(ty_defs.len(), 3);
    assert!(ty_defs.iter().all(|d| d.kind() == K::TypeDef));
    assert_eq!(ty_defs[0].name().as_deref(), Some("ZTY_NAME"));
    assert_eq!(ty_defs[1].name().as_deref(), Some("ZTY_STATUS"));
    assert_eq!(ty_defs[1].elements().count(), 3);
    assert_eq!(ty_defs[2].name().as_deref(), Some("ZTY_ADDR"));
    assert_eq!(ty_defs[2].elements().count(), 3);
    assert_truncated_prefix_sweep(cds_types, Dialect::Ddls);

    let advanced_view = "\
@AccessControl.authorizationCheck: #PRIVILEGED_ONLY
define view entity ZI_ADVANCED
  as select from /dmo/travel as Travel
    left outer join to exact one /dmo/customer as Customer
      on Travel.customer_id = Customer.customer_id
  association of many to exact one /dmo/agency as _Agency
    on $projection.AgencyId = _Agency.agency_id
    with default filter _Agency.country_code = 'DE'
{
  *,
  Travel.*,
  key Travel.travel_id as TravelId,
      Travel.agency_id as AgencyId,
      localized Customer.last_name as LastName,
      _Agency[ right outer: city = 'Berlin' ].name as AgencyName,
      row_number( ) over( partition by Travel.agency_id order by Travel.total_price descending ) as PriceRank,
      sum( Travel.total_price ) over( partition by Travel.agency_id order by Travel.travel_id rows between unbounded preceding and current row ) as RunningTotal
}
group by Travel.travel_id, Travel.agency_id, Customer.last_name, _Agency.name, Travel.total_price
having sum( Travel.total_price ) > 0
union all
select from /dmo/travel as Travel2
{
  key Travel2.travel_id as TravelId,
      Travel2.agency_id as AgencyId
}
group by Travel2.travel_id, Travel2.agency_id
having count( * ) > 0
";
    let sf_adv = assert_clean_round_trip(advanced_view, Dialect::Ddls);
    let def_adv = sf_adv.definitions().next().expect("ViewEntityDef");
    assert_eq!(def_adv.kind(), K::ViewEntityDef);
    assert!(
        def_adv
            .syntax()
            .descendants()
            .any(|n| n.kind() == K::WildcardExpr)
    );
    assert!(
        def_adv
            .syntax()
            .descendants()
            .any(|n| n.kind() == K::WindowSpec)
    );
    assert!(
        def_adv
            .syntax()
            .descendants()
            .any(|n| n.kind() == K::DefaultFilterClause)
    );
    assert_truncated_prefix_sweep(advanced_view, Dialect::Ddls);

    let ext_entities = "\
extend abstract entity ZA_PARAM with {
  extra_note : abap.char( 40 );
}
extend custom entity ZCE_EXT_FLIGHT with {
  extra_flag : abap.char( 1 );
}
";
    let sf_ee = assert_clean_round_trip(ext_entities, Dialect::Ddls);
    let ee_defs: Vec<_> = sf_ee.definitions().collect();
    assert_eq!(ee_defs.len(), 2);
    assert_eq!(ee_defs[0].kind(), K::ExtendViewDef);
    assert_eq!(ee_defs[0].elements().count(), 1);
    assert_eq!(ee_defs[1].kind(), K::ExtendViewDef);
    assert_eq!(ee_defs[1].elements().count(), 1);
    assert_truncated_prefix_sweep(ext_entities, Dialect::Ddls);

    let iface_bdef = "\
interface;
use draft;
define behavior for ZI_TRAVEL alias Travel
{
  use create;
  use update;
  use delete;
}
";
    let sf_ib = assert_clean_round_trip(iface_bdef, Dialect::Bdef);
    let first_stmt = sf_ib.statements().next().expect("interface header stmt");
    assert_eq!(first_stmt.words(), "interface");
    assert_truncated_prefix_sweep(iface_bdef, Dialect::Bdef);

    let srvd_leading = "\
@EndUserText.label: 'Travel Service'
define service ZUI_TRAVEL_LEAD {
  leading entity ZC_TRAVEL;
  expose ZC_TRAVEL as Travel;
  expose ZC_BOOKING as Booking;
}
";
    let _ = assert_clean_round_trip(srvd_leading, Dialect::Srvd);
    assert_truncated_prefix_sweep(srvd_leading, Dialect::Srvd);

    let dcl_replacing = "\
@MappingRole: true
define role ZR_BOOKING {
  grant select on ZI_BOOKING
    where _Customer.CountryCode = 'DE'
      and inheriting conditions from entity ZI_TRAVEL
          default true
          replacing { ROOT WITH _Travel, AgencyId WITH _Travel.AgencyId };
}
";
    let _ = assert_clean_round_trip(dcl_replacing, Dialect::Dcl);
    assert_truncated_prefix_sweep(dcl_replacing, Dialect::Dcl);
}
