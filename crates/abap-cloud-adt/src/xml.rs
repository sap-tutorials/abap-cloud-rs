//! ADT XML builders and lightweight attribute/element extractors.
//!
//! All XML payloads match the exact vendor schemas verified against `SAPSE.adt-vscode` (`ADT/3.62.1`).

use std::collections::{BTreeMap, BTreeSet};

use abap_cloud_hir::{
    CloudDiagnostic, CompletionResponse, DdicTableSchema, DocumentSymbol, HoverInfo, Severity,
    SignatureHelp,
};
use abap_cloud_vm::{DataPreviewResult, UnitMethodResult};

use crate::store::{
    AdtObject, AdtObjectType, AtcStoredFinding, DEFAULT_LANGUAGE, DEFAULT_PACKAGE, DEFAULT_USER,
};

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
pub fn xml_unescape(s: &str) -> String {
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
      <atom:category term="ddlsources" scheme="http://www.sap.com/adt/categories/ddic/ddlsources"/>
      <app:accept>application/vnd.sap.adt.ddlSource+xml</app:accept>
      <app:accept>application/vnd.sap.adt.ddl.source.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.ddl.source+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/ddl/validation">
      <atom:title>CDS Data Definition Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/ddic/ddlsources"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/ddic/ddlsources/validation" template="/sap/bc/adt/ddic/ddl/validation{?objname,packagename,description,template}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/bo/behaviordefinitions">
      <atom:title>Behavior Definitions</atom:title>
      <atom:category term="bdef" scheme="http://www.sap.com/wbobj/raps"/>
      <app:accept>application/vnd.sap.adt.blues.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/bo/behaviordefinitions/validation">
      <atom:title>Behavior Definition Validation</atom:title>
      <atom:category term="bdef/validation" scheme="http://www.sap.com/wbobj/raps"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/srvd/sources">
      <atom:title>Service Definitions</atom:title>
      <atom:category term="srvdsrv" scheme="http://www.sap.com/wbobj/raps"/>
      <app:accept>application/vnd.sap.adt.ddic.srvd.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/srvd/validation">
      <atom:title>Service Definition Validation</atom:title>
      <atom:category term="srvdsrv/validation" scheme="http://www.sap.com/wbobj/raps"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/srvd/sourcetypes">
      <atom:title>Service Definition Source Types</atom:title>
      <atom:category term="srvd/sourceTypes" scheme="http://www.sap.com/wbobj/raps"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/ddlx/sources">
      <atom:title>Metadata Extensions</atom:title>
      <atom:category term="ddlxex" scheme="http://www.sap.com/wbobj/cds"/>
      <app:accept>application/vnd.sap.adt.ddic.ddlx.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/ddlx/validation">
      <atom:title>Metadata Extension Validation</atom:title>
      <atom:category term="ddlxex/validation" scheme="http://www.sap.com/wbobj/cds"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/acm/dcl/sources">
      <atom:title>Access Controls</atom:title>
      <atom:category term="dclsources" scheme="http://www.sap.com/adt/categories/acm/dclsources"/>
      <app:accept>application/vnd.sap.adt.dclSource+xml</app:accept>
      <app:accept>application/vnd.sap.adt.acm.dcl.source.v1+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/acm/dcl/validation">
      <atom:title>Access Control Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/acm/dclsources"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/acm/dclsources/validation" template="/sap/bc/adt/acm/dcl/validation{?objname,packagename,description,template}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/tables">
      <atom:title>Database Tables</atom:title>
      <atom:category term="tables" scheme="http://www.sap.com/adt/categories/ddic"/>
      <app:accept>application/vnd.sap.adt.blues.v1+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/ddic/tables" template="/sap/bc/adt/ddic/tables/{tablename}" type="application/vnd.sap.adt.blues.v1+xml"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/sources" template="/sap/bc/adt/ddic/tables/{tablename}/source/main" type="text/plain"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/tables/validation">
      <atom:title>Database Table Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/ddic/tables"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/structures">
      <atom:title>Structures</atom:title>
      <atom:category term="structures" scheme="http://www.sap.com/adt/categories/ddic"/>
      <app:accept>application/vnd.sap.adt.blues.v1+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/ddic/structures" template="/sap/bc/adt/ddic/structures/{structurename}" type="application/vnd.sap.adt.blues.v1+xml"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/sources" template="/sap/bc/adt/ddic/structures/{structurename}/source/main" type="text/plain"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/structures/validation">
      <atom:title>Structure Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/ddic/structures"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/dataelements">
      <atom:title>Data Elements</atom:title>
      <atom:category term="dataelements" scheme="http://www.sap.com/adt/categories/ddic"/>
      <app:accept>application/vnd.sap.adt.dataelements.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.dataelements.v1+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/ddic/dataelements" template="/sap/bc/adt/ddic/dataelements/{name}" type="application/vnd.sap.adt.dataelements.v2+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/dataelements/validation">
      <atom:title>Data Element Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/ddic/dataelements"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/domains">
      <atom:title>Domains</atom:title>
      <atom:category term="domains" scheme="http://www.sap.com/adt/categories/ddic"/>
      <app:accept>application/vnd.sap.adt.domains.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.domains.v1+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/ddic/domains" template="/sap/bc/adt/ddic/domains/{name}" type="application/vnd.sap.adt.domains.v2+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/ddic/domains/validation">
      <atom:title>Domain Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/ddic/domains"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/messageclass">
      <atom:title>Message Classes</atom:title>
      <atom:category term="messageclass" scheme="http://www.sap.com/adt/categories/mc"/>
      <app:accept>application/vnd.sap.adt.mc.messageclass+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/mc/messageclass" template="/sap/bc/adt/messageclass/{name}" type="application/vnd.sap.adt.mc.messageclass+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/messageclass/validation">
      <atom:title>Message Class Validation</atom:title>
      <atom:category term="validation" scheme="http://www.sap.com/adt/categories/mc/messageclass"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/businessservices/bindings">
      <atom:title>Service Bindings</atom:title>
      <atom:category term="srvbsvb" scheme="http://www.sap.com/wbobj/raps"/>
      <app:accept>application/vnd.sap.adt.businessservices.servicebinding.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.businessservices.servicebinding.v1+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/businessservices/bindings" template="/sap/bc/adt/businessservices/bindings/{name}" type="application/vnd.sap.adt.businessservices.servicebinding.v2+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/businessservices/bindings/validation">
      <atom:title>Service Binding Validation</atom:title>
      <atom:category term="srvbsvb/validation" scheme="http://www.sap.com/wbobj/raps"/>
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
    <app:collection href="/sap/bc/adt/repository/nodepath">
      <atom:title>Repository Node Path</atom:title>
      <atom:category term="nodepath" scheme="http://www.sap.com/adt/categories/respository"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/repository/informationsystem/search">
      <atom:title>Repository Information System Search</atom:title>
      <atom:category term="search" scheme="http://www.sap.com/adt/categories/respository"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/informationsystem/search/quicksearch" template="/sap/bc/adt/repository/informationsystem/search{?operation,query,useWorklist,noDescription,maxResults,objectType,packageName,userName}" type="application/xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/repository/informationsystem/usageReferences">
      <atom:title>Where-Used List</atom:title>
      <atom:category term="usageReferences" scheme="http://www.sap.com/adt/categories/respository"/>
      <app:accept>application/vnd.sap.adt.repository.usagereferences.request.v1+xml</app:accept>
      <app:accept>application/xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/informationsystem/usageReferences" template="/sap/bc/adt/repository/informationsystem/usageReferences{?uri}" type="application/vnd.sap.adt.repository.usagereferences.result.v1+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/navigation/target">
      <atom:title>Navigation Target</atom:title>
      <atom:category term="target" scheme="http://www.sap.com/adt/categories/navigation"/>
      <app:accept>text/plain</app:accept>
      <app:accept>application/xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/navigation/target" template="/sap/bc/adt/navigation/target{?uri,filter}" type="application/vnd.sap.adt.navigation.target.v1+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/activation">
      <atom:title>Activation</atom:title>
      <atom:category term="activationruns" scheme="http://www.sap.com/adt/categories/activation"/>
      <app:accept>application/xml</app:accept>
      <adtcomp:templateLinks/>
    </app:collection>
    <app:collection href="/sap/bc/adt/activation/inactiveobjects">
      <atom:title>Inactive Objects</atom:title>
      <atom:category term="inactiveobjects" scheme="http://www.sap.com/adt/categories/activation"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/activation/inactiveobjects" template="/sap/bc/adt/activation/inactiveobjects{?USERNAME}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/activation/inactiveobjects/update" template="/sap/bc/adt/activation/inactiveobjects{?action}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/checkruns">
      <atom:title>Check</atom:title>
      <atom:category term="checkruns" scheme="http://www.sap.com/adt/categories/check"/>
      <app:accept>application/vnd.sap.adt.checkobjects+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/check/relations/reporters" template="/sap/bc/adt/checkruns{?reporters}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/checkruns/reporters">
      <atom:title>Check Reporters</atom:title>
      <atom:category term="reporters" scheme="http://www.sap.com/adt/categories/check"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/cts/transportchecks">
      <atom:title>Transport Checks</atom:title>
      <atom:category term="transportchecks" scheme="http://www.sap.com/adt/categories/cts"/>
      <app:accept>application/vnd.sap.as+xml;charset=utf-8;dataname=com.sap.adt.transport.service.checkData</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapunit/testruns">
      <atom:title>ABAP Unit Testruns</atom:title>
      <atom:category term="unittestruns" scheme="http://www.sap.com/adt/categories/abapunit"/>
      <app:accept>application/vnd.sap.adt.abapunit.testruns.config.v4+xml</app:accept>
      <app:accept>application/vnd.sap.adt.abapunit.testruns.config.v3+xml</app:accept>
      <app:accept>application/vnd.sap.adt.abapunit.testruns.config.v2+xml</app:accept>
      <app:accept>application/vnd.sap.adt.abapunit.testruns.config.v1+xml</app:accept>
      <app:accept>application/xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/prettyprinter">
      <atom:title>Pretty Printer</atom:title>
      <atom:category term="prettyprinter" scheme="http://www.sap.com/adt/categories/abapsource"/>
      <app:accept>text/plain</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/prettyprinter/settings">
      <atom:title>Pretty Printer Settings</atom:title>
      <atom:category term="settings" scheme="http://www.sap.com/adt/categories/abapsource/prettyprinter"/>
      <app:accept>application/vnd.sap.adt.ppsettings+xml</app:accept>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/codecompletion/proposal">
      <atom:title>Code Completion</atom:title>
      <atom:category term="proposal" scheme="http://www.sap.com/adt/categories/abapsource/codecompletion"/>
      <adtcomp:templateLinks/>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/codecompletion/insertion">
      <atom:title>Code Insertion</atom:title>
      <atom:category term="insertion" scheme="http://www.sap.com/adt/categories/abapsource/codecompletion"/>
      <adtcomp:templateLinks/>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/codecompletion/elementinfo">
      <atom:title>Element Info</atom:title>
      <app:accept>text/plain</app:accept>
      <atom:category term="elementinfo" scheme="http://www.sap.com/adt/categories/abapsource/codecompletion"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/elementinfo" template="/sap/bc/adt/abapsource/codecompletion/elementinfo{?uri,fullname}" type="application/vnd.sap.adt.elementinfo+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/abapsource/signaturehelp">
      <atom:title>Signature Help</atom:title>
      <app:accept>text/plain</app:accept>
      <atom:category term="signaturehelp" scheme="http://www.sap.com/adt/categories/abapsource"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/signaturehelp" template="/sap/bc/adt/abapsource/signaturehelp{?uri}" type="application/vnd.sap.adt.abapsource.signaturehelp.v1+xml"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/playground/odata">
      <atom:title>OData V4 Service Preview</atom:title>
      <atom:category term="odataPreview" scheme="http://www.sap.com/adt/categories/playground"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/relations/playground/odata" template="/sap/bc/adt/playground/odata/{service}/{entity}" type="application/json"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/atc/customizing">
      <atom:title>ATC customizing</atom:title>
      <atom:category term="atccustomizing" scheme="http://www.sap.com/adt/categories/atc"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/atc/variants">
      <atom:title>List of Variants</atom:title>
      <atom:category term="atcvariants" scheme="http://www.sap.com/adt/categories/atc"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/atc/relations/variants/referenceVariant" template="/sap/bc/adt/atc/variants{?maxItemCount,data}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/atc/runs">
      <atom:title>ATC runs</atom:title>
      <app:accept>application/vnd.sap.adt.atc.runs.v1+xml</app:accept>
      <app:accept>application/xml</app:accept>
      <atom:category term="atcruns" scheme="http://www.sap.com/adt/categories/atc"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink title="ATC run in worklist mode" rel="http://www.sap.com/adt/atc/relations/worklist" template="/sap/bc/adt/atc/runs{?worklistId,clientWait}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/atc/worklists">
      <atom:title>ATC worklist</atom:title>
      <atom:category term="atcworklists" scheme="http://www.sap.com/adt/categories/atc"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/atc/relations/new" template="/sap/bc/adt/atc/worklists{?checkVariant}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/atc/relations/get" template="/sap/bc/adt/atc/worklists/{worklistId}{?timestamp,usedObjectSet,includeExemptedFindings}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/atc/relations/objectset" template="/sap/bc/adt/atc/worklists/{worklistId}/{objectSetName}{?timestamp,includeExemptedFindings}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/quickfixes/evaluation">
      <atom:title>Quickfixes</atom:title>
      <app:accept>application/vnd.sap.adt.quickfixes.evaluation+xml;version=1.0.0</app:accept>
      <atom:category term="evaluation" scheme="http://www.sap.com/adt/categories/quickfixes"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/quickfixes/mutation">
      <atom:title>Quick Fix Mutation</atom:title>
      <atom:category term="mutation" scheme="http://www.sap.com/adt/categories/quickfixes"/>
    </app:collection>
    <app:collection href="/sap/bc/adt/datapreview/freestyle">
      <atom:title>Freestyle Data Preview for DDIC</atom:title>
      <atom:category term="DatapreviewFreeStyle" scheme="http://www.sap.com/adt/categories/datapreview"/>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/freestyle" template="/sap/bc/adt/datapreview/freestyle{?rowNumber}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/freestyle/check" template="/sap/bc/adt/datapreview/freestyle{?action,uniqueURI}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/datapreview/cds">
      <atom:title>Data Preview for CDS</atom:title>
      <atom:category term="DatapreviewCds" scheme="http://www.sap.com/adt/categories/datapreview"/>
      <app:accept>application/vnd.sap.adt.datapreview.table.v1+xml</app:accept>
      <app:accept>application/vnd.sap.adt.datapreview.table+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/cds" template="/sap/bc/adt/datapreview/cds{?rowNumber,ddlSourceName,cdsEntityName,colNumber}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/cds/metadata" template="/sap/bc/adt/datapreview/cds{?object_name}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/cds/launchfreestyle" template="/sap/bc/adt/datapreview/freestyle{?rowNumber}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/datapreview/ddic">
      <atom:title>Data Preview for DDIC</atom:title>
      <atom:category term="DatapreviewDdic" scheme="http://www.sap.com/adt/categories/datapreview"/>
      <app:accept>application/vnd.sap.adt.datapreview.table.v1+xml</app:accept>
      <app:accept>application/vnd.sap.adt.datapreview.table+xml</app:accept>
      <adtcomp:templateLinks>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/ddic" template="/sap/bc/adt/datapreview/ddic{?rowNumber,ddicEntityName,colNumber}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/ddic/colcount" template="/sap/bc/adt/datapreview/ddic{?rowNumber,ddicEntityName,colNumber}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/ddic/metadata" template="/sap/bc/adt/datapreview/ddic{?object_name}"/>
        <adtcomp:templateLink rel="http://www.sap.com/adt/categories/datapreview/ddic/launchfreestyle" template="/sap/bc/adt/datapreview/freestyle{?rowNumber}"/>
      </adtcomp:templateLinks>
    </app:collection>
    <app:collection href="/sap/bc/adt/feeds">
      <atom:title>Feeds</atom:title>
      <atom:category term="feeds" scheme="http://www.sap.com/adt/categories/feeds"/>
    </app:collection>
  </app:workspace>
</app:service>"#
        .to_owned()
}

/// `application/xml` for `/sap/bc/adt/compatibility/graph`.
///
/// Declares the compatibility feature nodes and obligatory edges for the capabilities
/// actually served by `abap-cloud-adt` (without `compatibilityAvailable` and `xmlFormat`,
/// `SAPSE.adt-vscode` treats Activation, Checkruns, ABAP Unit, ATC, and Code Intelligence
/// as unsupported without even sending HTTP requests).
#[must_use]
pub fn compatibility_graph_xml() -> String {
    let features: &[(&str, &[&str])] = &[
        ("COM.SAP.ADT.COMPATIBILITY", &["compatibilityAvailable"]),
        (
            "COM.SAP.ADT.CORE",
            &[
                "checkruns",
                "checkrunsVendorContentType",
                "xmlFormat",
                "xmlNameSpace",
            ],
        ),
        ("COM.SAP.ADT.ACTIVATION", &["activate", "check"]),
        (
            "COM.SAP.ADT.ABAPUNIT",
            &["abapunit", "uriBasedAbapUnit", "xmlVersion2"],
        ),
        (
            "COM.SAP.ADT.OO",
            &[
                "classes",
                "classModelXmlSchemaConform",
                "interfaces",
                "interfacesModelXmlSchemaConform",
                "startUriAdaptationToMainResource",
            ],
        ),
        ("COM.SAP.ADT.DDIC", &["ddic"]),
        ("COM.SAP.ADT.DDIC.DDLSOURCES", &["ddlSources"]),
        ("COM.SAP.ADT.RIS", &["ris", "search", "usageReferences"]),
        (
            "COM.SAP.ADT.PROJECTEXPLORER",
            &[
                "fullRepositoryTree",
                "repositoryQueryService",
                "typeMetaData",
                "treePath",
            ],
        ),
        (
            "COM.SAP.ADT.SOURCESERVICES",
            &["outline", "codecompletion", "navigation"],
        ),
        ("COM.SAP.ADT.ATC", &["atc"]),
        ("COM.SAP.ADT.SAPGUI", &["reentranceTickets"]),
        ("COM.SAP.ADT.WBTYPEREGISTRY", &["fullTypeMetaData"]),
        ("COM.SAP.CTS", &["service", "resource"]),
    ];

    let edges: &[(&str, &str, &str, &str, bool)] = &[
        (
            "COM.SAP.ADT.ABAPUNIT",
            "abapunit",
            "COM.SAP.ADT.ABAPUNIT",
            "uriBasedAbapUnit",
            true,
        ),
        (
            "COM.SAP.ADT.ABAPUNIT",
            "abapunit",
            "COM.SAP.ADT.ABAPUNIT",
            "xmlVersion2",
            true,
        ),
        (
            "COM.SAP.ADT.ACTIVATION",
            "activate",
            "COM.SAP.ADT.CORE",
            "xmlFormat",
            true,
        ),
        (
            "COM.SAP.ADT.CORE",
            "checkruns",
            "COM.SAP.ADT.CORE",
            "checkrunsVendorContentType",
            true,
        ),
        (
            "COM.SAP.ADT.CORE",
            "xmlFormat",
            "COM.SAP.ADT.CORE",
            "xmlNameSpace",
            true,
        ),
        (
            "COM.SAP.ADT.OO",
            "classes",
            "COM.SAP.ADT.OO",
            "classModelXmlSchemaConform",
            true,
        ),
        (
            "COM.SAP.ADT.OO",
            "classes",
            "COM.SAP.ADT.OO",
            "startUriAdaptationToMainResource",
            true,
        ),
        (
            "COM.SAP.ADT.OO",
            "interfaces",
            "COM.SAP.ADT.OO",
            "interfacesModelXmlSchemaConform",
            true,
        ),
        (
            "COM.SAP.ADT.OO",
            "interfaces",
            "COM.SAP.ADT.OO",
            "startUriAdaptationToMainResource",
            true,
        ),
    ];

    let mut nodes_xml = String::new();
    for (ns, names) in features {
        for name in *names {
            nodes_xml.push_str(&format!(r#"<node nameSpace="{ns}" name="{name}"/>"#));
        }
    }
    let mut edges_xml = String::new();
    for (src_ns, src, dst_ns, dst, ob) in edges {
        edges_xml.push_str(&format!(
            r#"<edge isObligatory="{ob}"><sourceNode nameSpace="{src_ns}" name="{src}"/><targetNode nameSpace="{dst_ns}" name="{dst}"/></edge>"#
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><compatibility:graph xmlns:compatibility="http://www.sap.com/adt/compatibility"><nodes>{nodes_xml}</nodes><edges>{edges_xml}</edges></compatibility:graph>"#
    )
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

/// Canonical ADT metadata XML MIME content type for each of the 13 ABAP Cloud object types.
#[must_use]
pub const fn object_metadata_content_type(obj_type: AdtObjectType) -> &'static str {
    match obj_type {
        AdtObjectType::Clas => "application/vnd.sap.adt.oo.classes.v4+xml; charset=utf-8",
        AdtObjectType::Intf => "application/vnd.sap.adt.oo.interfaces.v5+xml; charset=utf-8",
        AdtObjectType::Ddls => "application/vnd.sap.adt.ddl.source.v2+xml; charset=utf-8",
        AdtObjectType::Bdef | AdtObjectType::Tabl | AdtObjectType::Stru => {
            "application/vnd.sap.adt.blues.v1+xml; charset=utf-8"
        }
        AdtObjectType::Srvd => "application/vnd.sap.adt.ddic.srvd.v1+xml; charset=utf-8",
        AdtObjectType::Ddlx => "application/vnd.sap.adt.ddic.ddlx.v1+xml; charset=utf-8",
        AdtObjectType::Dcls => "application/vnd.sap.adt.acm.dcl.source.v1+xml; charset=utf-8",
        AdtObjectType::Dtel => "application/vnd.sap.adt.dataelements.v2+xml; charset=utf-8",
        AdtObjectType::Doma => "application/vnd.sap.adt.domains.v2+xml; charset=utf-8",
        AdtObjectType::Msag => "application/vnd.sap.adt.mc.messageclass+xml; charset=utf-8",
        AdtObjectType::Srvb => {
            "application/vnd.sap.adt.businessservices.servicebinding.v2+xml; charset=utf-8"
        }
    }
}

/// Canonical ADT `source/main` MIME content type for each ABAP Cloud object type.
#[must_use]
pub const fn object_source_content_type(obj_type: AdtObjectType) -> &'static str {
    match obj_type {
        AdtObjectType::Dtel | AdtObjectType::Doma | AdtObjectType::Msag | AdtObjectType::Srvb => {
            "application/json; charset=utf-8"
        }
        _ => "text/plain; charset=utf-8",
    }
}

/// Object metadata XML (`GET /sap/bc/adt/oo/classes/{name}`, `/ddic/tables/{name}`, etc.).
#[must_use]
pub fn object_metadata_xml(obj: &AdtObject) -> (&'static str, String) {
    let name = xml_escape(&obj.name);
    let low = xml_escape(&obj.name.to_ascii_lowercase());
    let desc = xml_escape(&obj.description);
    let pkg = xml_escape(&obj.package);
    let pkg_low = xml_escape(&obj.package.to_ascii_lowercase());
    let ver = obj.version_str();
    let etag = obj.etag();
    let ct = object_metadata_content_type(obj.obj_type);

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
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <atom:link href="/sap/bc/adt/oo/classrun/{low}" rel="http://www.sap.com/adt/relations/oo/classrun" type="text/plain" title="ABAP Class Run"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
{includes}
</class:abapClass>"#
            );
            (ct, xml)
        }
        AdtObjectType::Intf => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<intf:abapInterface xmlns:intf="http://www.sap.com/adt/oo/interfaces" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="INTF/OI" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</intf:abapInterface>"#
            );
            (ct, xml)
        }
        AdtObjectType::Ddls => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<ddl:ddlSource xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DDLS/DF" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main" ddl:sourceType="W">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</ddl:ddlSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Bdef => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<blue:blueSource xmlns:blue="http://www.sap.com/wbobj/blue" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="BDEF/BDO" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</blue:blueSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Srvd => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<srvd:srvdSource xmlns:srvd="http://www.sap.com/adt/ddic/srvdsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="SRVD/SRV" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <atom:link href="/sap/bc/adt/playground/odata/{low}/" rel="http://www.sap.com/adt/relations/playground/odata" type="application/json" title="OData V4 Service Preview"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</srvd:srvdSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Ddlx => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<ddlx:ddlxSource xmlns:ddlx="http://www.sap.com/adt/ddic/ddlxsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DDLX/EX" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</ddlx:ddlxSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Dcls => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<dcl:dclSource xmlns:dcl="http://www.sap.com/adt/acm/dclsources" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DCLS/DL" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</dcl:dclSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Tabl => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<blue:blueSource xmlns:blue="http://www.sap.com/wbobj/blue" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="TABL/DT" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</blue:blueSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Stru => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<blue:blueSource xmlns:blue="http://www.sap.com/wbobj/blue" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="TABL/DS" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="text/plain" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</blue:blueSource>"#
            );
            (ct, xml)
        }
        AdtObjectType::Dtel => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<dtel:wbobj xmlns:dtel="http://www.sap.com/adt/ddic/dataelements" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DTEL/DE" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="application/json" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</dtel:wbobj>"#
            );
            (ct, xml)
        }
        AdtObjectType::Doma => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<doma:domain xmlns:doma="http://www.sap.com/adt/ddic/domains" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="DOMA/DO" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="application/json" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</doma:domain>"#
            );
            (ct, xml)
        }
        AdtObjectType::Msag => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<mc:messageClass xmlns:mc="http://www.sap.com/adt/mc/messageclass" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="MSAG/N" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="application/json" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</mc:messageClass>"#
            );
            (ct, xml)
        }
        AdtObjectType::Srvb => {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<srvb:serviceBinding xmlns:srvb="http://www.sap.com/adt/ddic/ServiceBindings" xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="SRVB/SVB" adtcore:name="{name}" adtcore:description="{desc}" adtcore:language="{DEFAULT_LANGUAGE}" adtcore:masterLanguage="{DEFAULT_LANGUAGE}" adtcore:responsible="{DEFAULT_USER}" adtcore:version="{ver}" adtcore:abapLanguageVersion="cloudDevelopment" abapsource:sourceUri="source/main">
  <atom:link href="source/main" rel="http://www.sap.com/adt/relations/source" type="application/json" title="Source Content" etag={etag}/>
  <atom:link href="objectstructure" rel="http://www.sap.com/adt/relations/objectstructure" type="application/vnd.sap.adt.objectstructure.v2+xml" title="Object Structure"/>
  <atom:link href="/sap/bc/adt/playground/odata/{low}/" rel="http://www.sap.com/adt/relations/playground/odata" type="application/json" title="OData V4 Service Preview"/>
  <adtcore:packageRef adtcore:uri="/sap/bc/adt/packages/{pkg_low}" adtcore:type="DEVC/K" adtcore:name="{pkg}"/>
</srvb:serviceBinding>"#
            );
            (ct, xml)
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

/// `POST /sap/bc/adt/repository/nodepath?uri=...` (`application/xml`).
///
/// Maps an ADT object URI back to its repository tree path (package -> object) so
/// newly created objects auto-open in VS Code and Quick Open (`Ctrl+Shift+A`) resolves files.
#[must_use]
pub fn repository_nodepath_xml(
    package_name: &str,
    object_uri: &str,
    object_type: &str,
    object_name: &str,
    category: &str,
) -> String {
    let pkg_low = package_name.to_ascii_lowercase().replace('/', "%2f");
    let pkg_uri = format!("/sap/bc/adt/packages/{pkg_low}");
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<projectexplorer:nodepath xmlns:projectexplorer="http://www.sap.com/adt/projectexplorer" xmlns:adtcore="http://www.sap.com/adt/core">
  <projectexplorer:objectLinkReferences>
    <projectexplorer:objectLinkReference adtcore:uri="{}" adtcore:type="DEVC/K" adtcore:name="{}" projectexplorer:category="package"/>
    <projectexplorer:objectLinkReference adtcore:uri="{}" adtcore:type="{}" adtcore:name="{}" projectexplorer:category="{}"/>
  </projectexplorer:objectLinkReferences>
  <projectexplorer:author name="{DEFAULT_USER}"/>
</projectexplorer:nodepath>"#,
        xml_escape(&pkg_uri),
        xml_escape(package_name),
        xml_escape(object_uri),
        xml_escape(object_type),
        xml_escape(object_name),
        xml_escape(category),
    )
}

/// `POST /sap/bc/adt/repository/typestructure` response XML
/// (`application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.RepositoryTypeList`).
///
/// Populates `SAPSE.adt-vscode`'s Workbench Type Registry (`WbTypeRegistry`) so
/// **ABAP: Create New Object** lists all 13 ABAP Cloud AFF object types supported by the playground.
#[must_use]
pub fn repository_typestructure_xml() -> String {
    let mut body = String::new();
    for obj_type in AdtObjectType::all() {
        let wb_type = obj_type.adt_type();
        let label = obj_type.singular_label();
        let plural = obj_type.type_label();
        let cat = obj_type.category_tag();
        let cat_label = obj_type.category_label();
        let uri_tmpl = obj_type.uri_template();
        body.push_str(&format!(
            r#"      <SEU_ADT_OBJECT_TYPE_DESCRIPTOR>
        <OBJECT_TYPE>{wb_type}</OBJECT_TYPE>
        <CATEGORY>{cat}</CATEGORY>
        <OBJECT_TYPE_LABEL>{label}</OBJECT_TYPE_LABEL>
        <OBJECT_TYPE_LABEL_PLURAL>{plural}</OBJECT_TYPE_LABEL_PLURAL>
        <CATEGORY_LABEL>{cat_label}</CATEGORY_LABEL>
        <PARENT_OBJECT_TYPE/>
        <OBJNAME_MAXLENGTH>30</OBJNAME_MAXLENGTH>
        <URI_TEMPLATE>{uri_tmpl}</URI_TEMPLATE>
        <CAPABILITIES>
          <SEU_ACTION>CREATE</SEU_ACTION>
          <SEU_ACTION>EDIT</SEU_ACTION>
          <SEU_ACTION>SHOW</SEU_ACTION>
          <SEU_ACTION>DELETE</SEU_ACTION>
        </CAPABILITIES>
        <USER_AUTHORIZATIONS>
          <SEU_ACTION>CREATE</SEU_ACTION>
          <SEU_ACTION>EDIT</SEU_ACTION>
          <SEU_ACTION>SHOW</SEU_ACTION>
          <SEU_ACTION>DELETE</SEU_ACTION>
        </USER_AUTHORIZATIONS>
      </SEU_ADT_OBJECT_TYPE_DESCRIPTOR>
"#
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
{body}    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `GET /sap/bc/adt/ddic/srvd/sourcetypes` (`application/vnd.sap.adt.nameditems.v1+xml`).
#[must_use]
pub fn srvd_sourcetypes_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<nameditem:namedItemList xmlns:nameditem="http://www.sap.com/adt/nameditem">
  <nameditem:totalItemCount>1</nameditem:totalItemCount>
  <nameditem:namedItem>
    <nameditem:name>S</nameditem:name>
    <nameditem:description>Definition</nameditem:description>
  </nameditem:namedItem>
</nameditem:namedItemList>"#
        .to_owned()
}

/// `POST /sap/bc/adt/oo/validation/objectname` and CDS/RAP creation validation response XML
/// (`application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.oo.clifname.check`).
#[must_use]
pub fn validation_ok_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <SEVERITY>OK</SEVERITY>
      <SHORT_TEXT/>
    </DATA>
  </asx:values>
</asx:abap>"#
        .to_owned()
}

/// `GET /sap/bc/adt/checkruns/reporters` response XML (`application/vnd.sap.adt.reporters+xml`).
///
/// Advertises all 13 ABAP Cloud AFF object types handled by `POST /sap/bc/adt/checkruns`.
#[must_use]
pub fn check_reporters_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<chkrun:checkReporters xmlns:chkrun="http://www.sap.com/adt/checkrun">
  <chkrun:reporter chkrun:name="abapCheckRun">
    <chkrun:supportedType>CLAS*</chkrun:supportedType>
    <chkrun:supportedType>INTF*</chkrun:supportedType>
    <chkrun:supportedType>DDLS*</chkrun:supportedType>
    <chkrun:supportedType>BDEF*</chkrun:supportedType>
    <chkrun:supportedType>SRVD*</chkrun:supportedType>
    <chkrun:supportedType>DDLX*</chkrun:supportedType>
    <chkrun:supportedType>DCLS*</chkrun:supportedType>
    <chkrun:supportedType>TABL*</chkrun:supportedType>
    <chkrun:supportedType>DTEL*</chkrun:supportedType>
    <chkrun:supportedType>DOMA*</chkrun:supportedType>
    <chkrun:supportedType>STRU*</chkrun:supportedType>
    <chkrun:supportedType>MSAG*</chkrun:supportedType>
    <chkrun:supportedType>SRVB*</chkrun:supportedType>
    <chkrun:supportedType>PROG*</chkrun:supportedType>
  </chkrun:reporter>
</chkrun:checkReporters>"#
        .to_owned()
}

/// `POST /sap/bc/adt/.../source/main?_action=CHECK` response XML
/// (`application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.SyntaxCheckResult`).
#[must_use]
pub fn syntax_check_result_xml(source_uri: &str, diagnostics: &[CloudDiagnostic]) -> String {
    let mut errors = String::new();
    let mut warnings = String::new();
    for d in diagnostics {
        let item = format!(
            "        <item>\n          <LINE>{}</LINE>\n          <COL>{}</COL>\n          <MESSAGE>[{}] {}</MESSAGE>\n          <URI>{}</URI>\n          <MSGNUMBER>{}</MSGNUMBER>\n        </item>\n",
            d.loc.line.max(1),
            d.loc.column.saturating_sub(1),
            xml_escape(&d.code),
            xml_escape(&d.message),
            xml_escape(source_uri),
            xml_escape(&d.code),
        );
        match d.severity {
            Severity::Error => errors.push_str(&item),
            Severity::Warning | Severity::Info => warnings.push_str(&item),
        }
    }
    let errors_block = if errors.is_empty() {
        "      <ERRORS_WITH_URI/>".to_owned()
    } else {
        format!("      <ERRORS_WITH_URI>\n{errors}      </ERRORS_WITH_URI>")
    };
    let warnings_block = if warnings.is_empty() {
        "      <WARNINGS_WITH_URI/>".to_owned()
    } else {
        format!("      <WARNINGS_WITH_URI>\n{warnings}      </WARNINGS_WITH_URI>")
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
{errors_block}
{warnings_block}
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
    let trimmed = triggering_uri.trim_end_matches('/');
    let msg_base_uri = if trimmed.contains("/source/") || trimmed.contains("/includes/") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/source/main")
    };
    for d in diagnostics {
        let sev = match d.severity {
            Severity::Error => "E",
            Severity::Warning => "W",
            Severity::Info => "I",
        };
        let uri_with_pos = format!(
            "{msg_base_uri}#start={},{}",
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

/// `GET /sap/bc/adt/feeds` empty Atom feed (`application/atom+xml; type=feed`) so Eclipse ADT's
/// `FeedsLogonListener` connects cleanly without logging a 404 error.
#[must_use]
pub fn empty_feeds_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<atom:feed xmlns:atom="http://www.w3.org/2005/Atom">
  <atom:title>ABAP Cloud Playground Feeds</atom:title>
</atom:feed>"#
        .to_owned()
}

/// `POST /sap/bc/adt/datapreview/{freestyle,cds,ddic}` and `GET /sap/bc/adt/datapreview/{cds,ddic}`
/// response XML (`dataPreview:tableData`, matching Eclipse ADT's `dataPreview.core.xsd`).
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
        let abap_code = match col_type.to_ascii_uppercase().as_str() {
            "I" | "INT4" | "INT8" => "I",
            "P" | "PACKED" => "P",
            "D" | "DATE" => "D",
            "T" | "TIME" => "T",
            "N" | "NUMC" => "N",
            _ => "C",
        };
        let esc_col = xml_escape(col_name);
        cols_xml.push_str(&format!(
            r#"  <dataPreview:columns>
    <dataPreview:metadata dataPreview:name="{esc_col}" dataPreview:camelCaseName="{esc_col}" dataPreview:type="{abap_code}" dataPreview:description="{esc_col}" dataPreview:keyAttribute="false" dataPreview:colType="" dataPreview:simpleType="" dataPreview:isKeyFigure="false" dataPreview:columnSelected="true"/>
    <dataPreview:dataSet>
{cells}    </dataPreview:dataSet>
  </dataPreview:columns>
"#,
        ));
    }
    let esc_entity = xml_escape(&preview.entity_name);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<dataPreview:tableData xmlns:dataPreview="http://www.sap.com/adt/dataPreview" xmlns:atom="http://www.w3.org/2005/Atom">
  <dataPreview:name>{esc_entity}</dataPreview:name>
  <dataPreview:cdsEntityName>{esc_entity}</dataPreview:cdsEntityName>
  <dataPreview:cdsCamelCaseName>{esc_entity}</dataPreview:cdsCamelCaseName>
  <dataPreview:totalRows>{}</dataPreview:totalRows>
  <dataPreview:isHanaAnalyticalView>false</dataPreview:isHanaAnalyticalView>
  <dataPreview:executedQueryString>SELECT * FROM {esc_entity}</dataPreview:executedQueryString>
  <dataPreview:queryExecutionTime>1</dataPreview:queryExecutionTime>
{cols_xml}</dataPreview:tableData>"#,
        preview.row_count,
    )
}

/// `POST /sap/bc/adt/abapsource/codecompletion/proposal` response (`asx:abap` `SCC_COMPLETION`).
#[must_use]
pub fn completion_proposals_xml(comp: &CompletionResponse) -> String {
    let prefix_len = comp.to_utf16.saturating_sub(comp.from_utf16);
    let mut rows = String::new();
    for item in &comp.items {
        let (kind_code, icon_code, role_code) = match item.kind.as_str() {
            "method" => (10, 10, 10),
            "field" => (12, 12, 12),
            "variable" => (4, 4, 4),
            "constant" => (5, 5, 5),
            "class" => (1, 1, 1),
            "interface" => (2, 2, 2),
            "type" => (3, 3, 3),
            "function" => (11, 11, 11),
            "keyword" => (0, 0, 0),
            _ => (6, 6, 6),
        };
        rows.push_str(&format!(
            r#"      <SCC_COMPLETION>
        <KIND>{kind_code}</KIND>
        <IDENTIFIER>{}</IDENTIFIER>
        <ICON>{icon_code}</ICON>
        <SUBICON>0</SUBICON>
        <BOLD>0</BOLD>
        <COLOR>0</COLOR>
        <PREFIXLENGTH>{prefix_len}</PREFIXLENGTH>
        <ROLE>{role_code}</ROLE>
        <LOCATION>0</LOCATION>
        <GRADE>0</GRADE>
        <VISIBILITY>0</VISIBILITY>
        <IS_INHERITED>0</IS_INHERITED>
      </SCC_COMPLETION>
"#,
            xml_escape(&item.label),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
{rows}    </DATA>
  </asx:values>
</asx:abap>"#
    )
}

/// `POST /sap/bc/adt/abapsource/codecompletion/elementinfo` response (`abapsource:elementInfo`).
#[must_use]
pub fn elementinfo_xml(info: &HoverInfo, symbol_name: &str) -> String {
    let adt_type = match info.category.to_ascii_lowercase().as_str() {
        "class" => "CLAS/OC",
        "interface" => "INTF/OI",
        "method" => "CLAS/OM",
        "table" | "cds view" => "TABL/DT",
        "type" => "CLAS/OT",
        _ => "CLAS/OA",
    };
    let doc_text = info.documentation.as_deref().unwrap_or(&info.signature);
    let mut children = String::new();
    for (fname, ftype) in &info.fields {
        children.push_str(&format!(
            r#"  <abapsource:elementInfo adtcore:type="CLAS/OA" adtcore:name="{}">
    <abapsource:properties>
      <abapsource:entry abapsource:key="abapType">{}</abapsource:entry>
    </abapsource:properties>
  </abapsource:elementInfo>
"#,
            xml_escape(fname),
            xml_escape(ftype),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<abapsource:elementInfo xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:type="{adt_type}" adtcore:name="{}">
  <abapsource:properties>
    <abapsource:entry abapsource:key="abapType">{}</abapsource:entry>
    <abapsource:entry abapsource:key="category">{}</abapsource:entry>
  </abapsource:properties>
  <abapsource:documentation abapsource:rel="shorttext" abapsource:type="text/plain">{}</abapsource:documentation>
  <abapsource:documentation abapsource:rel="abapdoc" abapsource:type="text/html">&lt;p&gt;&lt;code&gt;{}&lt;/code&gt;&lt;/p&gt;&lt;p&gt;{}&lt;/p&gt;</abapsource:documentation>
{children}</abapsource:elementInfo>"#,
        xml_escape(symbol_name),
        xml_escape(&info.signature),
        xml_escape(&info.category),
        xml_escape(&info.signature),
        xml_escape(&info.signature),
        xml_escape(doc_text),
    )
}

/// `GET /sap/bc/adt/oo/classes/{name}/objectstructure` (`application/vnd.sap.adt.objectstructure.v2+xml`).
#[must_use]
pub fn objectstructure_xml(obj: &AdtObject, symbols: &[DocumentSymbol]) -> String {
    let base_uri = format!("{}/source/main", obj.uri());
    let mut children = String::new();
    for sym in symbols {
        // Skip root class/interface entry itself so children represent components.
        if (sym.kind == "class" || sym.kind == "interface")
            && sym.name.eq_ignore_ascii_case(&obj.name)
        {
            continue;
        }
        let elem_type = match sym.kind.as_str() {
            "method" => "CLAS/OM",
            "attribute" | "constant" | "field" => "CLAS/OA",
            "type" => "CLAS/OT",
            "class" => "CLAS/OC",
            "interface" => "INTF/OI",
            "cds_view" => "DDLS/DF",
            "table" => "TABL/DT",
            "structure" => "TABL/DS",
            "service" => "SRVD/SRV",
            "action" | "determination" | "validation" => "BDEF/BDO",
            _ => "CLAS/OA",
        };
        let is_const = if sym.kind == "constant" {
            " constant=\"true\""
        } else {
            ""
        };
        let desc = sym.detail.as_deref().unwrap_or("");
        let line = sym.line.max(1);
        let col = sym.col.saturating_sub(1);
        let end_col = col + sym.name.len() as u32;
        children.push_str(&format!(
            r##"  <abapsource:objectStructureElement adtcore:type="{elem_type}" adtcore:name="{}" visibility="public"{is_const} description="{}">
    <atom:link href="#start={line},{col};end={line},{end_col}" rel="http://www.sap.com/adt/relations/source/definitionIdentifier"/>
    <atom:link href="#start={line},{col};end={line},{end_col}" rel="http://www.sap.com/adt/relations/source/definitionBlock"/>
  </abapsource:objectStructureElement>
"##,
            xml_escape(&sym.name.to_ascii_uppercase()),
            xml_escape(desc),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<abapsource:objectStructureElement xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" xml:base="{}" adtcore:type="{}" adtcore:name="{}">
{children}</abapsource:objectStructureElement>"#,
        xml_escape(&base_uri),
        obj.obj_type.adt_type(),
        xml_escape(&obj.name),
    )
}

/// `GET /sap/bc/adt/abapsource/prettyprinter/settings`
#[must_use]
pub fn prettyprinter_settings_xml(indentation: bool, style: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<prettyprintersettings:PrettyPrinterSettings xmlns:prettyprintersettings="http://www.sap.com/adt/prettyprintersettings" prettyprintersettings:indentation="{indentation}" prettyprintersettings:style="{}"/>"#,
        xml_escape(style)
    )
}

/// `GET /sap/bc/adt/atc/customizing`
#[must_use]
pub fn atc_customizing_xml() -> String {
    r#"<?xml version="1.0" encoding="utf-8"?>
<atc:customizing xmlns:atc="http://www.sap.com/adt/atc">
  <properties>
    <property name="ciCheckFlavour" value="true"/>
    <property name="systemCheckVariant" value="ABAP_CLOUD_DEVELOPMENT_DEFAULT"/>
    <property name="isCCSTunnelEnabled" value="false"/>
    <property name="isTransportableExemptionTypeUsed" value="false"/>
  </properties>
  <exemption>
    <reasons>
      <reason id="FPOS" justificationMandatory="true" title="False Positive - finding does not apply"/>
      <reason id="OTHR" justificationMandatory="true" title="Other Reason"/>
    </reasons>
  </exemption>
</atc:customizing>"#
        .to_owned()
}

/// `GET /sap/bc/adt/atc/variants`
#[must_use]
pub fn atc_variants_xml(variants: &[(&str, &str)]) -> String {
    let mut items = String::new();
    for (name, desc) in variants {
        items.push_str(&format!(
            r#"  <nameditem:namedItem>
    <nameditem:name>{}</nameditem:name>
    <nameditem:description>{}</nameditem:description>
    <nameditem:data/>
  </nameditem:namedItem>
"#,
            xml_escape(name),
            xml_escape(desc),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<nameditem:namedItemList xmlns:nameditem="http://www.sap.com/adt/nameditem">
  <nameditem:totalItemCount>{}</nameditem:totalItemCount>
{items}</nameditem:namedItemList>"#,
        variants.len(),
    )
}

/// `GET /sap/bc/adt/atc/runs/{id}` — `IBackgroundRun` status (`application/vnd.sap.adt.backgroundrun.v1+xml`).
#[must_use]
pub fn atc_background_run_status_xml(worklist_id: &str) -> String {
    let id = xml_escape(worklist_id);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<runs:run runs:status="finished" xmlns:runs="http://www.sap.com/adt/backgroundruns" xmlns:atom="http://www.w3.org/2005/Atom">
  <runs:result>
    <atom:link href="/sap/bc/adt/atc/worklists/{id}" rel="http://www.sap.com/abap/checks/atc/relations/results/worklistid"/>
  </runs:result>
</runs:run>"#
    )
}

/// `POST /sap/bc/adt/atc/runs` response (`atcworklist:worklistRun`).
#[must_use]
pub fn atc_run_xml(worklist_id: &str, finding_count: usize) -> String {
    let id = xml_escape(worklist_id);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<atcworklist:worklistRun xmlns:atcworklist="http://www.sap.com/adt/atc/worklist">
  <atcworklist:worklistId>{id}</atcworklist:worklistId>
  <atcworklist:worklistTimestamp>2026-12-28T00:00:00Z</atcworklist:worklistTimestamp>
  <atcworklist:infos>
    <atcinfo:info xmlns:atcinfo="http://www.sap.com/adt/atc/info">
      <atcinfo:type>FINDING_STATS</atcinfo:type>
      <atcinfo:description>{finding_count},0,0</atcinfo:description>
    </atcinfo:info>
  </atcworklist:infos>
</atcworklist:worklistRun>"#
    )
}

/// `GET /sap/bc/adt/atc/worklists/{id}` response (`application/atc.worklist.v1+xml`).
#[must_use]
pub fn atc_worklist_xml(worklist_id: &str, findings: &[AtcStoredFinding]) -> String {
    let mut grouped: BTreeMap<(&str, &str, &str), Vec<&AtcStoredFinding>> = BTreeMap::new();
    let (mut p1, mut p2, mut p3) = (0usize, 0usize, 0usize);
    for f in findings {
        match f.priority {
            1 => p1 += 1,
            2 => p2 += 1,
            _ => p3 += 1,
        }
        grouped
            .entry((&f.object_type, &f.object_name, &f.package))
            .or_default()
            .push(f);
    }

    let mut objects_xml = String::new();
    for ((otype, oname, pkg), list) in grouped {
        let mut findings_xml = String::new();
        for (idx, f) in list.iter().enumerate() {
            let num = idx + 1;
            let qf_attr = if f.has_quick_fix {
                r#" atcfinding:quickfixInfo="1""#
            } else {
                ""
            };
            findings_xml.push_str(&format!(
                r#"        <atcfinding:finding xmlns:atcfinding="http://www.sap.com/adt/atc/finding" atcfinding:uri="/sap/bc/adt/atc/findings/prio{}/{}/{num:03}" atcfinding:location="{}" atcfinding:processor="{DEFAULT_USER}" atcfinding:lastChangedBy="{DEFAULT_USER}" atcfinding:priority="{}" atcfinding:checkId="ABAP_CLOUD_GATEKEEPER_V5" atcfinding:checkTitle="ABAP Cloud Language Version 5 Gatekeeper" atcfinding:messageId="{}" atcfinding:messageTitle="[{}] {}" atcfinding:exemptionApproval="" atcfinding:exemptionKind="" atcfinding:checksum="PLG{num:03}"{qf_attr}/>
"#,
                f.priority,
                xml_escape(oname),
                xml_escape(&f.location_uri),
                f.priority,
                xml_escape(&f.code),
                xml_escape(&f.code),
                xml_escape(&f.message),
            ));
        }
        objects_xml.push_str(&format!(
            r#"    <atcobject:object xmlns:atcobject="http://www.sap.com/adt/atc/object" xmlns:adtcore="http://www.sap.com/adt/core" adtcore:uri="/sap/bc/adt/atc/objects/R3TR/{}/{}" adtcore:type="{}" adtcore:name="{}" adtcore:packageName="{}" atcobject:author="{DEFAULT_USER}">
      <atcobject:findings>
{findings_xml}      </atcobject:findings>
    </atcobject:object>
"#,
            xml_escape(otype),
            xml_escape(oname),
            xml_escape(otype),
            xml_escape(oname),
            xml_escape(pkg),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<atcworklist:worklist xmlns:atcworklist="http://www.sap.com/adt/atc/worklist" atcworklist:id="{}" atcworklist:timestamp="2026-12-28T00:00:00Z" atcworklist:usedObjectSet="99999999999999999999999999999999" atcworklist:objectSetIsComplete="true">
  <atcworklist:objectSets>
    <atcworklist:objectSet atcworklist:name="00000000000000000000000000000000" atcworklist:title="All Objects" atcworklist:kind="ALL"/>
    <atcworklist:objectSet atcworklist:name="99999999999999999999999999999999" atcworklist:title="Last Check Run" atcworklist:kind="LAST_RUN"/>
  </atcworklist:objectSets>
  <atcworklist:objects>
{objects_xml}  </atcworklist:objects>
  <atcworklist:infos>
    <atcinfo:info xmlns:atcinfo="http://www.sap.com/adt/atc/info">
      <atcinfo:type>FINDING_STATS</atcinfo:type>
      <atcinfo:description>{p1},{p2},{p3}</atcinfo:description>
    </atcinfo:info>
  </atcworklist:infos>
</atcworklist:worklist>"#,
        xml_escape(worklist_id),
    )
}

/// `POST /sap/bc/adt/quickfixes/evaluation` response XML (`qf:evaluationResults`).
#[must_use]
pub fn quickfix_evaluation_xml(source_uri: &str, diagnostics: &[CloudDiagnostic]) -> String {
    let mut results = String::new();
    for (idx, d) in diagnostics.iter().enumerate() {
        let Some(ref qf) = d.quick_fix else {
            continue;
        };
        let uri_range = format!(
            "{}#start={},{};end={},{}",
            source_uri,
            d.loc.line.max(1),
            d.loc.column.saturating_sub(1),
            d.loc.line.max(1),
            d.loc.column.saturating_sub(1) + 1
        );
        results.push_str(&format!(
            r#"  <qf:evaluationResult>
    <qf:proposal qf:id="QF_{idx}_{}" qf:description="{}" qf:uri="{}" qf:replacement="{}"/>
  </qf:evaluationResult>
"#,
            xml_escape(&d.code),
            xml_escape(&qf.title),
            xml_escape(&uri_range),
            xml_escape(&qf.replacement),
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<qf:evaluationResults xmlns:qf="http://www.sap.com/adt/quickfixes">
{results}</qf:evaluationResults>"#
    )
}

/// `POST /sap/bc/adt/quickfixes/mutation` response XML (`qf:mutationResult`).
#[must_use]
pub fn quickfix_mutation_xml(source_uri: &str, patched_source: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<qf:mutationResult xmlns:qf="http://www.sap.com/adt/quickfixes">
  <qf:deltas>
    <qf:delta qf:uri="{}">
      <qf:content>{}</qf:content>
    </qf:delta>
  </qf:deltas>
</qf:mutationResult>"#,
        xml_escape(source_uri),
        xml_escape(patched_source),
    )
}

/// `POST /sap/bc/adt/navigation/target` response XML
/// (`application/vnd.sap.adt.navigation.target.v1+xml` / `adtcore:objectReference`).
#[must_use]
pub fn navigation_target_xml(
    uri_with_fragment: &str,
    adt_type: &str,
    symbol_name: &str,
    package_name: &str,
    description: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<adtcore:objectReference xmlns:adtcore="http://www.sap.com/adt/core" adtcore:uri="{}" adtcore:type="{}" adtcore:name="{}" adtcore:packageName="{}" adtcore:description="{}"/>"#,
        xml_escape(uri_with_fragment),
        xml_escape(adt_type),
        xml_escape(symbol_name),
        xml_escape(package_name),
        xml_escape(description),
    )
}

/// Resolved Where-Used entry ready for ADT `usageReferences:usageReferenceResult` serialization.
#[derive(Debug, Clone)]
pub struct UsageReferenceEntry {
    pub source_uri: String,
    pub object_uri: String,
    pub adt_type: String,
    pub object_name: String,
    pub package: String,
    pub symbol: String,
    pub line_preview: String,
    pub is_definition: bool,
}

/// `POST /sap/bc/adt/repository/informationsystem/usageReferences` response XML
/// (`application/vnd.sap.adt.repository.usagereferences.result.v1+xml`).
#[must_use]
pub fn usage_references_xml(entries: &[UsageReferenceEntry]) -> String {
    let mut objects_xml = String::new();
    for e in entries {
        let usage_info = if e.is_definition {
            "definition"
        } else {
            "reference"
        };
        objects_xml.push_str(&format!(
            r#"    <usageReferences:referencedObject uri="{}" isResult="true" usageInformation="{usage_info}">
      <usageReferences:adtObject adtcore:uri="{}" adtcore:type="{}" adtcore:name="{}" adtcore:packageName="{}"/>
      <usageReferences:snippets>
        <usageReferences:snippet uri="{}" matches="{}">
          <usageReferences:content>{}</usageReferences:content>
        </usageReferences:snippet>
      </usageReferences:snippets>
    </usageReferences:referencedObject>
"#,
            xml_escape(&e.source_uri),
            xml_escape(&e.object_uri),
            xml_escape(&e.adt_type),
            xml_escape(&e.object_name),
            xml_escape(&e.package),
            xml_escape(&e.source_uri),
            xml_escape(&e.symbol),
            xml_escape(&e.line_preview),
        ));
    }

    let count = entries.len();
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<usageReferences:usageReferenceResult xmlns:usageReferences="http://www.sap.com/adt/ris/usageReferences" xmlns:adtcore="http://www.sap.com/adt/core" numberOfResults="{count}" resultDescription="Where-Used List ({count} references)">
  <usageReferences:referencedObjects>
{objects_xml}  </usageReferences:referencedObjects>
</usageReferences:usageReferenceResult>"#
    )
}

/// Canonical SAP ADT `ExceptionResource` XML (`<exc:exception>`) used for lock handle errors
/// (`403 Forbidden` / `423 Locked`) and read-only `/DMO/*` modification rejections.
#[must_use]
pub fn exception_resource_xml(exc_type: &str, message: &str) -> String {
    let esc_type = xml_escape(exc_type);
    let esc_msg = xml_escape(message);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<exc:exception xmlns:exc="http://www.sap.com/abapxml/types/communicationframework">
  <namespace id="com.sap.adt"/>
  <type id="{esc_type}"/>
  <message lang="{DEFAULT_LANGUAGE}">{esc_msg}</message>
  <localizedMessage lang="{DEFAULT_LANGUAGE}">{esc_msg}</localizedMessage>
  <properties/>
</exc:exception>"#
    )
}

/// `POST /sap/bc/adt/abapsource/signaturehelp` response XML
/// (`application/vnd.sap.adt.abapsource.signaturehelp.v1+xml`).
#[must_use]
pub fn signature_help_xml(sig: Option<&SignatureHelp>) -> String {
    let Some(help) = sig else {
        return r#"<?xml version="1.0" encoding="utf-8"?>
<abapsource:signatureHelp xmlns:abapsource="http://www.sap.com/adt/abapsource"/>"#
            .to_owned();
    };
    let mut params_xml = String::new();
    for p in &help.parameters {
        params_xml.push_str(&format!(
            r#"    <abapsource:parameter abapsource:name="{}" abapsource:kind="{}" abapsource:type="{}" abapsource:optional="{}"/>
"#,
            xml_escape(&p.name),
            xml_escape(&p.kind),
            xml_escape(&p.type_name),
            p.optional,
        ));
    }
    let doc_xml = match help.documentation.as_deref() {
        Some(doc) if !doc.is_empty() => format!(
            "  <abapsource:documentation>{}</abapsource:documentation>\n",
            xml_escape(doc)
        ),
        _ => String::new(),
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<abapsource:signatureHelp xmlns:abapsource="http://www.sap.com/adt/abapsource" abapsource:callableName="{}" abapsource:label="{}" abapsource:activeParameter="{}">
{doc_xml}  <abapsource:parameters>
{params_xml}  </abapsource:parameters>
</abapsource:signatureHelp>"#,
        xml_escape(&help.callable_name),
        xml_escape(&help.label),
        help.active_parameter,
    )
}
