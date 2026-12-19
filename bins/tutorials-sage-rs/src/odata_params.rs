//! OData V4 unbound action & function path/parameter parsing for `/author/*`.
//!
//! Supports both bare (`/author/isSlugAvailable`) and qualified
//! (`/author/AuthorSageService.isSlugAvailable`) paths, as well as OData function
//! parameter syntax like `/author/getNamingBundle(etag='W/"naming-abc"')` and
//! `/author/getPublishMonitorRuns(scope='mine',channel='qa',limit=25)`.

use std::collections::HashMap;

/// Parsed `/author/<segment>` route name and inline OData function parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedODataCall {
    pub name: String,
    pub params: HashMap<String, String>,
}

/// Parse the path segment after `/author/` into canonical operation name + inline params.
pub fn parse_odata_segment(segment: &str) -> ParsedODataCall {
    let decoded = url::form_urlencoded::parse(format!("p={segment}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| segment.to_owned());

    let (raw_name, raw_params) = match decoded.find('(') {
        Some(open) if decoded.ends_with(')') => (
            &decoded[..open],
            Some(&decoded[open + 1..decoded.len() - 1]),
        ),
        _ => (decoded.as_str(), None),
    };

    let canonical_name = raw_name
        .strip_prefix("AuthorSageService.")
        .unwrap_or(raw_name)
        .trim()
        .to_owned();

    let mut params = HashMap::new();
    if let Some(inner) = raw_params {
        parse_odata_param_list(inner, &mut params);
    }

    ParsedODataCall {
        name: canonical_name,
        params,
    }
}

fn parse_odata_param_list(input: &str, out: &mut HashMap<String, String>) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip whitespace and commas
        while i < len && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= len {
            break;
        }
        let key_start = i;
        while i < len && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[key_start..i].trim();
        if i >= len || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        let val = if bytes[i] == b'\'' {
            i += 1; // skip opening quote
            let mut buf = String::new();
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        buf.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    let ch = input[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
                }
            }
            buf
        } else {
            let val_start = i;
            while i < len && bytes[i] != b',' {
                i += 1;
            }
            let raw = input[val_start..i].trim();
            if raw.eq_ignore_ascii_case("null") {
                String::new()
            } else {
                raw.to_owned()
            }
        };

        if !key.is_empty() {
            out.insert(key.to_owned(), val);
        }
    }
}
