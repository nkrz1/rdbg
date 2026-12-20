use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct McpToolDef {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

pub fn mcp_tool_result(text: String, is_error: bool) -> Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_defaults_params_to_null() {
        let req: JsonRpcRequest = serde_json::from_str(r#"{"method":"ping"}"#).unwrap();
        assert!(req.jsonrpc.is_none());
        assert!(req.id.is_none());
        assert_eq!(req.method, "ping");
        assert!(req.params.is_null());
    }

    #[test]
    fn request_reads_id_and_params() {
        let req: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pe_open"}}"#)
                .unwrap();
        assert_eq!(req.jsonrpc.as_deref(), Some("2.0"));
        assert_eq!(req.id, Some(json!(7)));
        assert_eq!(req.params["name"], "pe_open");
    }

    #[test]
    fn request_requires_method_field() {
        assert!(serde_json::from_str::<JsonRpcRequest>(r#"{"id":1}"#).is_err());
    }

    #[test]
    fn ok_response_serializes_without_error_or_id_when_missing() {
        let resp = JsonRpcResponse::ok(None, json!({"ok":true}));
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["result"]["ok"], true);
        assert!(value.get("error").is_none());
        assert!(value.get("id").is_none());
    }

    #[test]
    fn ok_response_keeps_id_when_present() {
        let resp = JsonRpcResponse::ok(Some(json!("abc")), json!([]));
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value["id"], "abc");
    }

    #[test]
    fn err_response_serializes_error_and_skips_result() {
        let resp = JsonRpcResponse::err(Some(json!(3)), -32601, "method not found");
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(value["error"]["code"], -32601);
        assert_eq!(value["error"]["message"], "method not found");
        assert!(value.get("result").is_none());
        assert_eq!(value["id"], 3);
    }

    #[test]
    fn tool_result_success_shape() {
        let value = mcp_tool_result("hello".into(), false);
        assert_eq!(value["content"][0]["type"], "text");
        assert_eq!(value["content"][0]["text"], "hello");
        assert_eq!(value["isError"], false);
    }

    #[test]
    fn tool_result_error_shape() {
        let value = mcp_tool_result("bad".into(), true);
        assert_eq!(value["content"][0]["text"], "bad");
        assert_eq!(value["isError"], true);
    }

    #[test]
    fn tool_def_serializes_input_schema_camel_case() {
        let def = McpToolDef {
            name: "demo",
            description: "Demo tool",
            input_schema: json!({"type":"object"}),
        };
        let value = serde_json::to_value(&def).unwrap();
        assert_eq!(value["name"], "demo");
        assert_eq!(value["description"], "Demo tool");
        assert_eq!(value["inputSchema"]["type"], "object");
        assert!(value.get("input_schema").is_none());
    }
}
