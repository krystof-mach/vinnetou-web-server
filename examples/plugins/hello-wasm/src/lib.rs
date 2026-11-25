use std::alloc::{alloc, Layout};

#[no_mangle]
pub extern "C" fn vinnetou_alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let layout = Layout::from_size_align(len as usize, 1).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[no_mangle]
pub extern "C" fn vinnetou_on_hook(ptr: i32, len: i32) -> i64 {
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut env: serde_json::Value = serde_json::from_slice(input).unwrap_or_default();
    if let Some(headers) = env
        .pointer_mut("/request/headers")
        .and_then(|v| v.as_object_mut())
    {
        headers.insert(
            "x-hello-wasm".to_string(),
            serde_json::Value::String("vinnetou-wasm-abi-v1".to_string()),
        );
    }

    let result = serde_json::json!({
        "abi_version": 1,
        "decision": {
            "action": "modified_request",
            "request_id": env["request"]["request_id"],
            "client_ip": env["request"]["client_ip"],
            "host": env["request"]["host"],
            "method": env["request"]["method"],
            "uri": env["request"]["uri"],
            "path": env["request"]["path"],
            "query": env["request"]["query"],
            "protocol": env["request"]["protocol"],
            "tls": env["request"]["tls"],
            "headers": env["request"]["headers"],
            "body": env["request"]["body"],
        }
    });
    let bytes = serde_json::to_vec(&result).unwrap();
    let out_ptr = vinnetou_alloc(bytes.len() as i32);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
    }
    ((out_ptr as i64) << 32) | (bytes.len() as i64 & 0xFFFF_FFFF)
}
