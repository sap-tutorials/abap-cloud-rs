//! JUnit XML serializer for `abap-cloud test --format junit`.

use std::collections::BTreeMap;

use abap_cloud_vm::UnitMethodResult;

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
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

#[must_use]
pub fn render_junit(unit_tests: &[UnitMethodResult], runtime_error: Option<&str>) -> String {
    let mut by_class: BTreeMap<&str, Vec<&UnitMethodResult>> = BTreeMap::new();
    for u in unit_tests {
        by_class.entry(u.class_name.as_str()).or_default().push(u);
    }

    let total_tests = unit_tests.len() + usize::from(runtime_error.is_some());
    let total_failures = unit_tests.iter().filter(|u| !u.passed).count();
    let total_errors = usize::from(runtime_error.is_some());

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuites name=\"abap-cloud\" tests=\"{total_tests}\" failures=\"{total_failures}\" errors=\"{total_errors}\">\n"
    ));

    for (class_name, cases) in by_class {
        let suite_failures = cases.iter().filter(|u| !u.passed).count();
        xml.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{suite_failures}\" errors=\"0\">\n",
            xml_escape(class_name),
            cases.len()
        ));
        for case in cases {
            if case.passed {
                xml.push_str(&format!(
                    "    <testcase classname=\"{}\" name=\"{}\"/>\n",
                    xml_escape(&case.class_name),
                    xml_escape(&case.method_name)
                ));
            } else {
                let msg = case
                    .failure_message
                    .as_deref()
                    .unwrap_or("assertion failed");
                xml.push_str(&format!(
                    "    <testcase classname=\"{}\" name=\"{}\">\n      <failure message=\"{}\">{}</failure>\n    </testcase>\n",
                    xml_escape(&case.class_name),
                    xml_escape(&case.method_name),
                    xml_escape(msg),
                    xml_escape(msg)
                ));
            }
        }
        xml.push_str("  </testsuite>\n");
    }

    if let Some(err_msg) = runtime_error {
        xml.push_str(
            "  <testsuite name=\"abap-cloud-runtime\" tests=\"1\" failures=\"0\" errors=\"1\">\n",
        );
        xml.push_str(&format!(
            "    <testcase classname=\"abap-cloud-runtime\" name=\"execution\">\n      <error message=\"{}\">{}</error>\n    </testcase>\n",
            xml_escape(err_msg),
            xml_escape(err_msg)
        ));
        xml.push_str("  </testsuite>\n");
    }

    xml.push_str("</testsuites>\n");
    xml
}
