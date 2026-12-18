fn main() {
    let v: serde_json::Value = serde_json::from_str(r#"{"ok":true}"#).expect("valid json");
    println!("{v}");
}
