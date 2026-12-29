//! Reign module ABI v1. A fresh Wasm instance serves exactly one JSON request.
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize, Serialize)]
pub struct Request {
    pub sub: String,
    pub client_id: String,
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Value,
    /// Private to this module and user. Null until the first successful update.
    pub data: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub status: u16,
    pub body: Value,
    /// A replacement document. Accepted only for successful write requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save: Option<Value>,
}

impl Response {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            save: None,
        }
    }

    pub fn save(mut self, data: Value) -> Self {
        self.save = Some(data);
        self
    }
}

#[doc(hidden)]
pub fn invoke(bytes: &[u8], handler: fn(Request) -> Response) -> Vec<u8> {
    let request = serde_json::from_slice(bytes).expect("invalid request");
    serde_json::to_vec(&handler(request)).expect("invalid response")
}

/// Exports a handler without raw pointer dereferences in guest code.
/// The host drops the instance (including both buffers) after each call.
#[macro_export]
macro_rules! export {
    ($handler:path) => {
        #[cfg(target_arch = "wasm32")]
        mod reign_exports {
            use super::*;
            std::thread_local! {
                static BUFFER: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
            }

            #[unsafe(no_mangle)]
            pub extern "C" fn reign_alloc(len: u32) -> u32 {
                BUFFER.with_borrow_mut(|buf| {
                    buf.resize(len as usize, 0);
                    buf.as_mut_ptr() as u32
                })
            }

            #[unsafe(no_mangle)]
            pub extern "C" fn reign_handle() -> u64 {
                BUFFER.with_borrow_mut(|buf| {
                    *buf = $crate::invoke(buf, $handler);
                    ((buf.as_ptr() as u64) << 32) | buf.len() as u64
                })
            }
        }
    };
}
