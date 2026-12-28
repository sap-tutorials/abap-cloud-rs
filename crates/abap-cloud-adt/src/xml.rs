//! ADT XML builders and lightweight attribute/element extractors.
//!
//! All XML payloads match the exact vendor schemas verified against `SAPSE.adt-vscode` (`ADT/3.62.1`).

use std::collections::BTreeSet;

use abap_cloud_hir::{CloudDiagnostic, DdicTableSchema, Severity};
use abap_cloud_vm::{DataPreviewResult, UnitMethodResult};

use crate::store::{AdtObject, AdtObjectType, DEFAULT_LANGUAGE, DEFAULT_PACKAGE, DEFAULT_USER};

/// Escape XML special characters for text nodes and double-quoted attribute values.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Extract the first occurrence of an XML attribute `name="value"` (or `prefix:name="value"`).
#[must_use]
pub fn extract_xml_attr(xml: &str, attr_local_name: &str) -> Option<String> {
    extract_all_xml_attrs(xml, attr_local_name)
        .into_iter()
        .next()
}

/// Extract all occurrences of an XML attribute matching `attr_local_name` (with or without namespace prefix).
#[must_use]
pub fn extract_all_xml_attrs(xml: &str, attr_local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("{attr_local_name}=\"");
    let bytes = xml.as_bytes();
    let mut pos = 0;
    while let Some(idx) = xml[pos..].find(&needle) {
        let abs = pos + idx;
        // Ensure boundary before attribute name is whitespace or ':' (namespace prefix)
        let boundary_ok =
            abs == 0 || matches!(bytes[abs - 1], b' ' | b'\t' | b'\n' | b'\r' | b':' | b'<');
        let val_start = abs + needle.len();
        if boundary_ok && let Some(end_rel) = xml[val_start..].find('"') {
            out.push(xml_unescape(&xml[val_start..val_start + end_rel]));
            pos = val_start + end_rel + 1;
        } else {
            pos = val_start;
        }
    }
    out
}

/// Extract inner text of the first `<TAG>...</TAG>` (case-insensitive tag match).
#[must_use]
pub fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml_unescape(xml[start..start + end].trim()))
}

#[must_use]
fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// `application/vnd.sap.adt.core.http.session.v3+xml`
#[must_use]
pub fn http_session_xml(session_id: &str) -> String {
    let sid = xml_escape(session_id);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<http:session xmlns:http="http://www.sap.com/adt/http" xmlns:atom="http://www.w3.org/2005/Atom">
  <atom:link href="/sap/bc/adt/core/http/sessions/{sid}" rel="http://www.sap.com/adt/categories/core/http/sessions/securitysession" title="Security session"/>
  <atom:link href="/sap/public/bc/icf/logoff" rel="http://www.sap.com/adt/categories/core/http/sessions/logoff" title="Logoff resource"/>
  <atom:link href="/sap/bc/adt/core/http/systeminformation" rel="http://www.sap.com/adt/categories/core/http/system/systeminformation" type="application/vnd.sap.adt.core.http.systeminformation.v1+json" title="System information resource"/>
  <http:properties>
    <http:property name="inactivityTimeout">1800</http:property>
  </http:properties>
</http:session>"#
    )
}

/// `application/atomsvc+xml` for `/sap/bc/adt/discovery` & `/sap/bc/adt/core/discovery`.
#[must_use]
pub fn discovery_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<app:service xmlns:app="http://www.w3.org/2007/app" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:adtcomp="http://www.sap.com/adt/compatibility">
  <app:workspace>
    <atom:title>ABAP Cloud Playground</atom:title>
    <app:collection href="/sap/bc/adt/oo/classes">
      <atom:title>Classes</atom:title>
      <atom:category term="classes" scheme="http://www.sap.com/adt/categories/oo"/>
      <app:accept>application/vnd.sap.adt.oo.classes.v4+xml</app:accept>
      <app:accept>application/vnd.sap.adt.oo.classes.v3+xml</app:accept>
      <app:accept>application/vnd.sap.adt.oo.classes.v2+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/oo/classes" template="/sap/bc/adt/oo/classes/{classname}" type="application/vnd.sap.adt.oo.classes.v4+xml"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/sources" template="/sap/bc/adt/oo/classes/{classname}/source/main" type="text/plain"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/oo/interfaces">
      <atom:title>Interfaces</atom:title>
      <atom:category term="interfaces" scheme="http://www.sap.com/adt/categories/oo"/>
      <app:accept>application/vnd.sap.adt.oo.interfaces.v5+xml</app:accept>
      <app:accept>application/vnd.sap.adt.oo.interfaces.v2+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/oo/interfaces" template="/sap/bc/adt/oo/interfaces/{interfacename}" type="application/vnd.sap.adt.oo.interfaces.v5+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/oo/classrun">
      <atom:title>ABAP Class Run</atom:title>
      <atom:category term="classrun" scheme="http://www.sap.com/adt/categories/oo"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/oo/classrun" template="/sap/bc/adt/oo/classrun/{classname}" type="text/plain"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/ddl/sources">
      <atom:title>CDS Data Definitions</atom:title>
      <atom:category term="ddlsources" scheme="http://www.sap.com/adt/categories/ddic/ddl"/>
      <app:accept>application/vnd.sap.adt.ddl.source.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.ddl.source+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/bo/behaviordefinitions">
      <atom:title>Behavior Definitions</atom:title>
      <atom:category term="behaviordefinitions" scheme="http://www.sap.com/adt/categories/bo"/>
      <app:accept>application/vnd.sap.adt.blues.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/srvd/sources">
      <atom:title>Service Definitions</atom:title>
      <atom:category term="srvdsources" scheme="http://www.sap.com/adt/categories/ddic/srvd"/>
      <app:accept>application/vnd.sap.adt.ddic.srvd.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/ddlx/sources">
      <atom:title>Metadata Extensions</atom:title>
      <atom:category term="ddlxsources" scheme="http://www.sap.com/adt/categories/ddic/ddlx"/>
      <app:accept>application/vnd.sap.adt.ddic.ddlx.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/acm/dcl/sources">
      <atom:title>Access Controls</atom:title>
      <atom:category term="dclsources" scheme="http://www.sap.com/adt/categories/acm/dcl"/>
      <app:accept>application/vnd.sap.adt.acm.dcl.source.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/tables">
      <atom:title>Database Tables</atom:title>
      <atom:category term="tables" scheme="http://www.sap.com/adt/categories/ddic"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/packages">
      <atom:title>Packages</atom:title>
      <atom:category term="packages" scheme="http://www.sap.com/adt/categories/packages"/>
      <app:accept>application/vnd.sap.adt.packages.v2+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/repository/nodestructure">
      <atom:title>Repository Node Structure</atom:title>
      <atom:category term="nodestructure" scheme="http://www.sap.com/adt/categories/repository"/>
      <app:accept>application/vnd.sap.as+xml;charset=UTF-8;dataname=null</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/repository/informationsystem/search">
      <atom:title>Repository Information System Search</atom:title>
      <atom:category term="search" scheme="http://www.sap.com/adt/categories/repository"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/informationsystem/search/quicksearch" template="/sap/bc/adt/repository/informationsystem/search{?operation,query,useWorklist,noDescription,maxResults,objectType,packageName,userName}" type="application/xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/activation">
      <atom:title>Activation</atom:title>
      <atom:category term="activation" scheme="http://www.sap.com/adt/categories/activation"/>
      <app:accept>application/xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/activation" template="/sap/bc/adt/activation{?method,preauditRequested}" type="application/xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/activation/inactiveobjects">
      <atom:title>Inactive Objects</atom:title>
      <atom:category term="inactiveobjects" scheme="http://www.sap.com/adt/categories/activation"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/checkruns">
      <atom:title>Check Runs</atom:title>
      <atom:category term="checkruns" scheme="http://www.sap.com/adt/categories/checkruns"/>
      <app:accept>application/vnd.sap.adt.checkobjects+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/cts/transportchecks">
      <atom:title>Transport Checks</atom:title>
      <atom:category term="transportchecks" scheme="http://www.sap.com/adt/categories/cts"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapunit/testruns">
      <atom:title>ABAP Unit Test Runs</atom:title>
      <atom:category term="testruns" scheme="http://www.sap.com/adt/categories/abapunit"/>
      <app:accept>application/vnd.sap.adt.abapunit.testruns.config.v4+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/prettyprinter/format">
      <atom:title>Pretty Printer</atom:title>
      <atom:category term="prettyprinter" scheme="http://www.sap.com/adt/categories/abapsource"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/datapreview/freestyle">
      <atom:title>Data Preview Freestyle SQL</atom:title>
      <atom:category term="freestyle" scheme="http://www.sap.com/adt/categories/datapreview"/>
    </app:collection>
  </app:workspace>
</app:service>"#
        .to_owned()
}

/// `application/xml` for `/sap/bc/adt/compatibility/graph`.
#[must_use]
pub fn compatibility_graph_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?><compatibility:graph xmlns:compatibility="http://www.sap.com/adt/compatibility"><nodes/><edges/></compatibility:graph>"#.to_owned()
}

/// `application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.RepositoryObjectTreeContent`
#[must_use]
pub fn nodestructure_packages_xml() -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <TREE_CONTENT>
        <SEU_ADT_REPOSITORY_OBJ_NODE>
          <OBJECT_TYPE>DEVC/K</OBJECT_TYPE>
          <OBJECT_NAME>{DEFAULT_PACKAGE}</OBJECT_NAME>
          <TECH_NAME>{DEFAULT_PACKAGE}</TECH_NAME>
          <OBJECT_URI>/sap/bc/adt/packages/zplayground</OBJECT_URI>
          <OBJECT_VIT_URI/>
          <EXPANDABLE>X</EXPANDABLE>
          <DESCRIPTION>ABAP Cloud Playground Package (Language Version 5)</DESCRIPTION>
        </SEU_ADT_REPOSITORY_OBJ_NODE>
        <SEU_ADT_REPOSITORY_OBJ_NODE>
          <OBJECT_TYPE>DEVC/K</OBJECT_TYPE>
          <OBJECT_NAME>/DMO/FLIGHT</OBJECT_NAME>
          <TECH_NAME>/DMO/FLIGHT</TECH_NAME>
          <OBJECT_URI>/sap/bc/adt/packages/%2fdmo%2fflight</OBJECT_URI>
          <OBJECT_VIT_URI/>
          <EXPANDABLE>X</EXPANDABLE>
          <DESCRIPTION>Flight Reference Scenario Tables (Read-Only)</DESCRIPTION>
        </SEU_ADT_REPOSITORY_OBJ_NODE>
      </TREE_CONTENT>
      <CATEGORIES/>
      <OBJECT_TYPES/>
    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `POST /sap/bc/adt/repository/nodestructure` for objects inside `ZPLAYGROUND` / `$TMP`.
#[must_use]
pub fn nodestructure_objects_xml(objects: &[&AdtObject], filter_node_key: Option<&str>) -> String {
    let mut tree = String::new();
    let mut categories_seen: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
    let mut types_seen: BTreeSet<(&'static str, &'static str, &'static str, &'static str)> =
        BTreeSet::new();

    for obj in objects {
        let t = obj.obj_type;
        categories_seen.insert((t.category_tag(), t.category_label()));
        types_seen.insert((t.adt_type(), t.category_tag(), t.type_label(), t.node_id()));

        let include_in_tree = match filter_node_key {
            None | Some("") | Some("000000") => true,
            Some(key) => key == t.node_id(),
        };
        if include_in_tree {
            tree.push_str(&format!(
                r#"        <SEU_ADT_REPOSITORY_OBJ_NODE>
          <OBJECT_TYPE>{}</OBJECT_TYPE>
          <OBJECT_NAME>{}</OBJECT_NAME>
          <TECH_NAME>{}</TECH_NAME>
          <OBJECT_URI>{}</OBJECT_URI>
          <OBJECT_VIT_URI/>
          <EXPANDABLE/>
          <DESCRIPTION>{}</DESCRIPTION>
        </SEU_ADT_REPOSITORY_OBJ_NODE>
"#,
                t.adt_type(),
                xml_escape(&obj.name),
                xml_escape(&obj.name),
                xml_escape(&obj.uri()),
                xml_escape(&obj.description),
            ));
        }
    }

    let mut cats = String::new();
    for (tag, label) in categories_seen {
        cats.push_str(&format!(
            "        <SEU_ADT_OBJECT_CATEGORY_INFO><CATEGORY>{tag}</CATEGORY><CATEGORY_LABEL>{label}</CATEGORY_LABEL></SEU_ADT_OBJECT_CATEGORY_INFO>\n"
        ));
    }

    let mut types_xml = String::new();
    for (adt_type, cat_tag, label, node_id) in types_seen {
        types_xml.push_str(&format!(
            "        <SEU_ADT_OBJECT_TYPE_INFO><OBJECT_TYPE>{adt_type}</OBJECT_TYPE><CATEGORY_TAG>{cat_tag}</CATEGORY_TAG><OBJECT_TYPE_LABEL>{label}</OBJECT_TYPE_LABEL><NODE_ID>{node_id}</NODE_ID></SEU_ADT_OBJECT_TYPE_INFO>\n"
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <TREE_CONTENT>
{tree}      </TREE_CONTENT>
      <CATEGORIES>
{cats}      </CATEGORIES>
      <OBJECT_TYPES>
{types_xml}      </OBJECT_TYPES>
    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `POST /sap/bc/adt/repository/nodestructure` for read-only `/DMO/FLIGHT` DDIC tables.
#[must_use]
pub fn nodestructure_dmo_tables_xml(
    schemas: &[DdicTableSchema],
    filter_node_key: Option<&str>,
) -> String {
    let mut tree = String::new();
    let include = matches!(
        filter_node_key,
        None | Some("") | Some("000000") | Some("000010")
    );
    if include {
        for s in schemas {
            let encoded = s.name.to_ascii_lowercase().replace('/', "%2f");
            tree.push_str(&format!(
                r#"        <SEU_ADT_REPOSITORY_OBJ_NODE>
          <OBJECT_TYPE>TABL/DT</OBJECT_TYPE>
          <OBJECT_NAME>{}</OBJECT_NAME>
          <TECH_NAME>{}</TECH_NAME>
          <OBJECT_URI>/sap/bc/adt/ddic/tables/{encoded}</OBJECT_URI>
          <OBJECT_VIT_URI/>
          <EXPANDABLE/>
          <DESCRIPTION>Pre-seeded /DMO/ Flight Reference Table (Read-Only)</DESCRIPTION>
        </SEU_ADT_REPOSITORY_OBJ_NODE>
"#,
                xml_escape(&s.name),
                xml_escape(&s.name),
            ));
        }
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <TREE_CONTENT>
{tree}      </TREE_CONTENT>
      <CATEGORIES>
        <SEU_ADT_OBJECT_CATEGORY_INFO><CATEGORY>dictionary</CATEGORY><CATEGORY_LABEL>Dictionary</CATEGORY_LABEL></SEU_ADT_OBJECT_CATEGORY_INFO>
      </CATEGORIES>
      <OBJECT_TYPES>
        <SEU_ADT_OBJECT_TYPE_INFO><OBJECT_TYPE>TABL/DT</OBJECT_TYPE><CATEGORY_TAG>dictionary</CATEGORY_TAG><OBJECT_TYPE_LABEL>Database Tables</OBJECT_TYPE_LABEL><NODE_ID>000010</NODE_ID></SEU_ADT_OBJECT_TYPE_INFO>
      </OBJECT_TYPES>
    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// Package metadata XML (`GET /sap/bc/adt/packages/{name}`).
#[must_use]
pub fn package_metadata_xml(name: &str, description: &str) -> String {
    let up = xml_escape(&name.to_ascii_uppercase());
    let desc = xml_escape(description);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<pak:package xmlns:pak="http://www.sap.com/adt/packages" xmlns:adtcore="http://www.sap.com/adt/core" adtcore:type="DEVC/K" adtcore:name="{up}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:abapLanguageVersion="cloudDevelopment">
  <pak:attributes pak:packageType="development" pak:recordChanges="false"/>
  <pak:transport>
    <pak:softwareComponent pak:name="ZLOCAL"/>
  </pak:transport>
</pak:package>"#
    )
}

/// Object metadata XML (`GET /sap/bc/adt/oo/classes/{name}`, `/oo/interfaces/{name}`, `/ddic/ddl/sources/{name}`, etc.).
#[must_use]
pub fn object_metadata_xml(obj: &AdtObject) -> (&'static str, String) {
    let name = xml_escape(&obj.name);
    let low = xml_escape(&obj.name.to_ascii_lowercase());
    let desc = xml_escape(&obj.description);
    let pkg = xml_escape(&obj.package);
    let pkg_low = xml_escape(&obj.package.to_ascii_lowercase());
    let ver = obj.version_str();
    let etag = obj.etag();

    match obj.obj_type {
        AdtObjectType::Clas => {
            let mut includes = format!(
                r#"  <class:include adtcore:name="{name}" adtcore:type="CLAS/OC" adtcore:version="{ver}" class:includeType="main" abapsource:sourceUri="source/main">
    <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" etag={etag}/>
  </class:include>"#
            );
            includes.push_str(&format!(
                r#"
  <class:include adtcore:name="{name}" adtcore:type="CLAS/OC" adtcore:version="{ver}" class:includeType="testclasses" abapsource:sourceUri="includes/testclasses">
    <atom:link href="includes/testclasses" rel="http://www.sap.com/adt/relations/source" type="text/plain" etag={etag}/>
  </class:include>
  <class:include adtcore:name="{name}" adtcore:type="CLAS/OC" adtcore:version="{ver}" class:includeType="definitions" abapsource:sourceUri="includes/definitions">
    <atom:link href="includes/definitions" rel="http://www.sap.com/adt/relations/source" type="text/plain" etag={etag}/>
  </class:include>
  <class:include adtcore:name="{name}" adtcore:type="CLAS/OC" adtcore:version="{ver}" class:includeType="implementations" abapsource:sourceUri="includes/implementations">
    <atom:link href="includes/implementations" rel="http://www.sap.com/adt/relations/source" type="text/plain" etag={etag}/>
  </class:include>"#
            ));

            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<class:abapClass xmlns:class="http://www.sap.com/adt/oo/classes" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="CLAS/OC" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" class:final="true" class:visibility="public" class:category="generalObjectType" abapsource:sourceUri="source/main" abapsource:fixPointArithmetic="true" abapsource:activeUnicodeCheck="true">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="/sap/bc/adt/oo/classrun/{low}" rel="http://www.sap.com/adt/relations/oo/classrun" type="text/plain" title="ABAP Class Run"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
{includes}
</class:abapClass>"#
            );
            (
                "application/vnd.sap.adt.oo.classes.v4+xml; charset=utf-8",
                xml,
            )
        }
        AdtObjectType::Intf => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<intf:abapInterface xmlns:intf="http://www.sap.com/adt/oo/interfaces" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="INTF/OI" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</intf:abapInterface>"#
            );
            (
                "application/vnd.sap.adt.oo.interfaces.v5+xml; charset=utf-8",
                xml,
            )
        }
        AdtObjectType::Ddls => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<ddl:ddlSource xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DDLS/DF" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main" ddl:sourceType="W">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</ddl:ddlSource>"#
            );
            (
                "application/vnd.sap.adt.ddl.source.v2+xml; charset=utf-8",
                xml,
            )
        }
        AdtObjectType::Bdef => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<blue:blueSource xmlns:blue="http://www.sap.com/wbobj/blue" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="BDEF/BDO" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</blue:blueSource>"#
            );
            ("application/vnd.sap.adt.blues.v1+xml; charset=utf-8", xml)
        }
        AdtObjectType::Srvd => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<srvd:srvdSource xmlns:srvd="http://www.sap.com/adt/ddic/srvdsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="SRVD/SRV" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</srvd:srvdSource>"#
            );
            (
                "application/vnd.sap.adt.ddic.srvd.v1+xml; charset=utf-8",
                xml,
            )
        }
        AdtObjectType::Ddlx => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<ddlx:ddlxSource xmlns:ddlx="http://www.sap.com/adt/ddic/ddlxsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DDLX/EX" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</ddlx:ddlxSource>"#
            );
            (
                "application/vnd.sap.adt.ddic.ddlx.v1+xml; charset=utf-8",
                xml,
            )
        }
        AdtObjectType::Dcls => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<dcl:dclSource xmlns:dcl="http://www.sap.com/adt/acm/dclsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DCLS/DL" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</dcl:dclSource>"#
            );
            (
                "application/vnd.sap.adt.acm.dcl.source.v1+xml; charset=utf-8",
                xml,
            )
        }
    }
}

/// Read-only `/DMO/*` DDIC database table metadata XML.
#[must_use]
pub fn dmo_table_metadata_xml(schema: &DdicTableSchema) -> String {
    let name = xml_escape(&schema.name);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<blue:blueSource xmlns:blue="http://www.sap.com/wbobj/blue" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="TABL/DT" adtcore:name="{name}" adtcore:description="Pre-seeded /DMO/ Flight Reference Table (Read-Only)" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="SAP" adtcore:version="active" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag="&quot;1&quot;"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/%2fdmo%2fflight" adtcore:type="DEVC/K" adtcore:name="/DMO/FLIGHT"/>
</blue:blueSource>"#
    )
}

/// Generate clean ABAP Dictionary DDL text for a built-in `/DMO/*` table schema.
#[must_use]
pub fn dmo_table_ddl_source(schema: &DdicTableSchema) -> String {
    let mut ddl = format!(
        "@EndUserText.label : 'Pre-seeded {} reference table'\n@AbapCatalog.tableCategory : #TRANSPARENT\ndefine table {} {{\n",
        schema.name,
        schema.name.to_ascii_lowercase()
    );
    for f in &schema.row_type.fields {
        let is_key = schema
            .key_fields
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&f.name));
        let prefix = if is_key { "  key " } else { "      " };
        ddl.push_str(&format!(
            "{}{:<16} : {:?};\n",
            prefix,
            f.name.to_ascii_lowercase(),
            f.ty
        ));
    }
    ddl.push_str("}\n");
    ddl
}

/// `POST ...?_action=LOCK` response XML.
#[must_use]
pub fn lock_result_xml(lock_handle: &str) -> String {
    let handle = xml_escape(lock_handle);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <LOCK_HANDLE>{handle}</LOCK_HANDLE>
      <CORRNR/>
      <CORRUSER/>
      <CORRTEXT/>
      <IS_LOCAL>X</IS_LOCAL>
      <IS_LINK_UP/>
      <MODIFICATION_SUPPORT>NoModification</MODIFICATION_SUPPORT>
      <SCOPE_MESSAGES/>
    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `POST /sap/bc/adt/checkruns` response XML (`application/vnd.sap.adt.checkmessages+xml`).
#[must_use]
pub fn checkruns_xml(triggering_uri: &str, diagnostics: &[CloudDiagnostic]) -> String {
    let mut msgs = String::new();
    let has_errors = diagnostics.iter().any(|d| d.severity == Severity::Error);
    for d in diagnostics {
        let sev = match d.severity {
            Severity::Error => "E",
            Severity::Warning => "W",
            Severity::Info => "I",
        };
        let uri_with_pos = format!(
            "{}#start={},{}",
            triggering_uri.trim_end_matches('/'),
            d.loc.line.max(1),
            d.loc.column.saturating_sub(1)
        );
        msgs.push_str(&format!(
            r#"      <chkrun:checkMessage chkrun:uri="{}" chkrun:type="{sev}" chkrun:shortText="[{}] {}"/>
"#,
            xml_escape(&uri_with_pos),
            xml_escape(&d.code),
            xml_escape(&d.message),
        ));
    }

    let status_text = if has_errors {
        "Syntax or ABAP Cloud v5 errors found"
    } else {
        "Object contains no errors"
    };

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<chkrun:checkRunReports xmlns:chkrun="http://www.sap.com/adt/checkrun">
  <chkrun:checkReport chkrun:reporter="abapCheckRun" chkrun:triggeringUri="{}" chkrun:status="processed" chkrun:statusText="{status_text}">
    <chkrun:checkMessageList>
{msgs}    </chkrun:checkMessageList>
  </chkrun:checkReport>
</chkrun:checkRunReports>"#,
        xml_escape(triggering_uri)
    )
}

/// `POST /sap/bc/adt/activation` response XML (`chkl:messages`).
#[must_use]
pub fn activation_xml(diagnostics: &[CloudDiagnostic]) -> String {
    let mut body = String::new();
    for d in diagnostics {
        if d.severity == Severity::Info {
            continue;
        }
        let sev = match d.severity {
            Severity::Error => "E",
            Severity::Warning => "W",
            Severity::Info => "I",
        };
        body.push_str(&format!(
            r#"  <msg type="{sev}" line="{}" column="{}"><shortText><txt>[{}] {}</txt></shortText></msg>
"#,
            d.loc.line.max(1),
            d.loc.column.max(1),
            xml_escape(&d.code),
            xml_escape(&d.message),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<chkl:messages xmlns:chkl="http://www.sap.com/abapxml/checklist">
{body}</chkl:messages>"#
    )
}

/// `GET /sap/bc/adt/activation/inactiveobjects` response XML.
#[must_use]
pub fn inactive_objects_xml(objects: &[&AdtObject]) -> String {
    let mut entries = String::new();
    for obj in objects {
        if !obj.is_inactive() {
            continue;
        }
        entries.push_str(&format!(
            r#"  <ioc:entry>
    <ioc:object>
      <ioc:ref adtcore:uri="{}" adtcore:type="{}" adtcore:name="{}" adtcore:parentUri="/sap/bc/adt/packages/{}"/>
      <ioc:deleted>false</ioc:deleted>
    </ioc:object>
  </ioc:entry>
"#,
            xml_escape(&obj.uri()),
            obj.obj_type.adt_type(),
            xml_escape(&obj.name),
            xml_escape(&obj.package.to_ascii_lowercase()),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<ioc:inactiveObjects xmlns:ioc="http://www.sap.com/abapxml/inactiveCtsObjects" xmlns:adtcore="http://www.sap.com/adt/core">
{entries}</ioc:inactiveObjects>"#
    )
}

/// `POST /sap/bc/adt/abapunit/testruns` response XML (`application/vnd.sap.adt.abapunit.testruns.result.v2+xml`).
#[must_use]
pub fn abapunit_result_xml(
    program_uri: &str,
    program_name: &str,
    results: &[UnitMethodResult],
) -> String {
    // Group unit methods by test class name.
    let mut by_class: std::collections::BTreeMap<&str, Vec<&UnitMethodResult>> =
        std::collections::BTreeMap::new();
    for r in results {
        by_class.entry(r.class_name.as_str()).or_default().push(r);
    }

    let mut classes_xml = String::new();
    for (cls, methods) in by_class {
        let mut methods_xml = String::new();
        for m in methods {
            let alerts = if m.passed {
                String::new()
            } else {
                let msg = m.failure_message.as_deref().unwrap_or("Assertion failed");
                format!(
                    r#"          <alerts>
            <alert kind="failedAssertion" severity="critical">
              <title>{}</title>
              <details><detail text="{}"/></details>
            </alert>
          </alerts>"#,
                    xml_escape(msg),
                    xml_escape(msg),
                )
            };
            methods_xml.push_str(&format!(
                r#"        <testMethod adtcore:uri="{}" adtcore:name="{}" executionTime="0.001" unit="s">
{alerts}
        </testMethod>
"#,
                xml_escape(&format!("{program_uri}/includes/testclasses")),
                xml_escape(&m.method_name),
            ));
        }

        classes_xml.push_str(&format!(
            r#"      <testClass adtcore:uri="{}" adtcore:name="{}" durationCategory="short" riskLevel="harmless">
        <testMethods>
{methods_xml}        </testMethods>
      </testClass>
"#,
            xml_escape(&format!("{program_uri}/includes/testclasses")),
            xml_escape(cls),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<aunit:runResult xmlns:aunit="http://www.sap.com/adt/aunit" xmlns:adtcore="http://www.sap.com/adt/core">
  <alerts/>
  <program adtcore:uri="{}" adtcore:type="CLAS/OC" adtcore:name="{}">
    <alerts/>
    <testClasses>
{classes_xml}    </testClasses>
  </program>
</aunit:runResult>"#,
        xml_escape(program_uri),
        xml_escape(program_name),
    )
}

/// `GET /sap/bc/adt/repository/informationsystem/search` quickSearch response XML.
#[must_use]
pub fn quicksearch_xml(hits: &[(String, String, String, String, String)]) -> String {
    let mut items = String::new();
    for (uri, obj_type, name, pkg, desc) in hits {
        items.push_str(&format!(
            r#"  <adtcore:objectReference adtcore:uri="{}" adtcore:type="{}" adtcore:name="{}" adtcore:packageName="{}" adtcore:description="{}"/>
"#,
            xml_escape(uri),
            xml_escape(obj_type),
            xml_escape(name),
            xml_escape(pkg),
            xml_escape(desc),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">
{items}</adtcore:objectReferences>"#
    )
}

/// `POST /sap/bc/adt/cts/transportchecks` local-only response (no transport request required).
#[must_use]
pub fn transportchecks_xml(package: &str) -> String {
    let pkg = xml_escape(package);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <PGMID>R3TR</PGMID>
      <OBJECT>CLAS</OBJECT>
      <DEVCLASS>{pkg}</DEVCLASS>
      <OPERATION>I</OPERATION>
      <RESULT>S</RESULT>
      <RECORDING>N</RECORDING>
      <LOCKED/>
      <LOCKS/>
      <REQUESTS/>
      <MESSAGES/>
    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `POST /sap/bc/adt/datapreview/freestyle` response XML (`dataPreview:tableDataSet`).
#[must_use]
pub fn datapreview_xml(preview: &DataPreviewResult) -> String {
    let mut cols_xml = String::new();
    for (col_idx, (col_name, col_type)) in preview.columns.iter().enumerate() {
        let mut cells = String::new();
        for row in &preview.rows {
            let val = row.get(col_idx).map(String::as_str).unwrap_or("");
            cells.push_str(&format!(
                "      <dataPreview:data>{}</dataPreview:data>\n",
                xml_escape(val)
            ));
        }
        cols_xml.push_str(&format!(
            r#"  <dataPreview:columns>
    <dataPreview:metadata dataPreview:name="{}" dataPreview:type="{}" dataPreview:description="{}"/>
    <dataPreview:dataSet>
{cells}    </dataPreview:dataSet>
  </dataPreview:columns>
"#,
            xml_escape(col_name),
            xml_escape(col_type),
            xml_escape(col_name),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<dataPreview:tableDataSet xmlns:dataPreview="http://www.sap.com/adt/dataPreview">
  <dataPreview:totalRows>{}</dataPreview:totalRows>
  <dataPreview:isHanaAnalyticalView>false</dataPreview:isHanaAnalyticalView>
  <dataPreview:executedQueryString>{}</dataPreview:executedQueryString>
  <dataPreview:queryExecutionTime>1.0</dataPreview:queryExecutionTime>
{cols_xml}</dataPreview:tableDataSet>"#,
        preview.row_count,
        xml_escape(&preview.entity_name),
    )
}
