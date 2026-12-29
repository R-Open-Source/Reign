use reign_module::{Request, Response};
use serde_json::json;

reign_module::export!(handle);

pub fn handle(req: Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/settings") => {
            let data = if req.data.is_null() {
                json!({})
            } else {
                req.data
            };
            Response::json(200, data)
        }
        ("PUT", "/settings") if req.body.is_object() => {
            Response::json(200, json!({"saved": true})).save(req.body)
        }
        ("PUT", "/settings") => Response::json(422, json!({"error": "expected_object"})),
        _ => Response::json(404, json!({"error": "not_found"})),
    }
}
