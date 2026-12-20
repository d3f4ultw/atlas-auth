use api::modules::openapi::api_doc::ApiDoc;
use serde_json::Value;
use std::collections::BTreeSet;
use utoipa::OpenApi;

fn keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect()
}
fn schema<'a>(document: &'a Value, name: &str) -> &'a Value {
    &document["components"]["schemas"][name]
}
fn fields<'a>(schema: &'a Value, name: &str) -> Option<&'a Value> {
    schema
        .get("properties")
        .and_then(|p| p.get(name))
        .or_else(|| {
            ["allOf", "oneOf", "anyOf"].iter().find_map(|key| {
                schema
                    .get(key)
                    .and_then(Value::as_array)
                    .and_then(|items| items.iter().find_map(|item| fields(item, name)))
            })
        })
}
fn requires(schema: &Value, field: &str) -> bool {
    schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item == field))
        || schema
            .get("allOf")
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|item| requires(item, field)))
        || ["oneOf", "anyOf"].iter().any(|key| {
            schema
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    !items.is_empty() && items.iter().all(|item| requires(item, field))
                })
        })
}

fn nullable(value: &Value) -> bool {
    let has_nullable_flag = value.get("nullable") == Some(&Value::Bool(true));
    if let Some(kind) = value.get("type") {
        if !has_nullable_flag
            && !(kind == "null"
                || kind
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == "null")))
        {
            return false;
        }
    }
    if let Some(items) = value.get("allOf").and_then(Value::as_array) {
        if items.is_empty() || !items.iter().all(nullable) {
            return false;
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(items) = value.get(key).and_then(Value::as_array) {
            let matching = items.iter().filter(|item| nullable(item)).count();
            if matching == 0 || (key == "oneOf" && matching != 1) {
                return false;
            }
        }
    }
    has_nullable_flag
        || value.get("type").is_some()
        || ["oneOf", "anyOf", "allOf"]
            .iter()
            .any(|key| value.get(key).is_some())
}

fn assert_keys(value: &Value, expected: &[&str]) {
    assert_eq!(keys(value), expected.iter().copied().collect());
}

#[test]
fn s01_openapi_paths_parameters_errors_and_schema_parity() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let paths = [
        ("/admin/context", "ContextResponse", false),
        ("/admin/users", "UsersResponse", false),
        ("/admin/users/{user_id}", "UserResponse", true),
        ("/admin/users/{user_id}/sessions", "SessionsResponse", true),
        ("/admin/audit", "AuditResponse", false),
    ];
    let admin_paths: BTreeSet<_> = doc["paths"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|path| path.starts_with("/admin/"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        admin_paths,
        paths
            .iter()
            .map(|(path, _, _)| *path)
            .chain([
                "/admin/confirmations",
                "/admin/confirmations/v2",
                "/admin/operation-references",
                "/admin/operation-references/v2",
                "/admin/operations",
                "/admin/users/{user_id}/password-recovery",
                "/admin/users/{user_id}/email-verification",
                "/admin/users/{user_id}/role",
                "/admin/operations/{operation_id}",
                "/admin/operations/{operation_id}/resolve",
                "/admin/users/{user_id}/suspend",
                "/admin/users/{user_id}/disable",
                "/admin/users/{user_id}/reactivate",
                "/admin/users/{user_id}/manageable-sessions",
                "/admin/users/{user_id}/sessions/{management_id}/revoke",
            ])
            .collect()
    );
    assert_eq!(
        doc["components"]["securitySchemes"]["bearer_auth"]["scheme"],
        "bearer"
    );
    for (path, success, target) in paths {
        let operation = &doc["paths"][path]["get"];
        for method in ["post", "put", "patch", "delete"] {
            assert!(
                doc["paths"][path].get(method).is_none(),
                "unexpected {method} {path}"
            );
        }
        assert!(operation["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.get("bearer_auth").is_some()));
        assert!(operation.get("requestBody").is_none());
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            format!("#/components/schemas/{success}")
        );
        for status in ["400", "401", "403", "500", "503"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/AdminErrorResponse",
                "{path} {status}"
            );
        }
        if target {
            assert_eq!(
                operation["responses"]["404"]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/AdminErrorResponse"
            );
        }
        for key in ["status", "data"] {
            assert!(
                requires(schema(&doc, success), key),
                "{success}.{key} required"
            );
        }
        let example = &schema(&doc, success)["example"];
        assert_keys(example, &["status", "data"]);
        assert_eq!(example["status"], "ok");
    }
    for (path, max) in [
        ("/admin/users", 100),
        ("/admin/users/{user_id}/sessions", 50),
        ("/admin/audit", 50),
    ] {
        let parameters = doc["paths"][path]["get"]["parameters"].as_array().unwrap();
        for (name, min, maximum, default) in [("limit", 1, max, 20), ("offset", 0, 100000, 0)] {
            let parameter = parameters.iter().find(|p| p["name"] == name).unwrap();
            assert_eq!(parameter["in"], "query");
            assert_eq!(parameter["required"], false);
            assert_eq!(parameter["schema"]["type"], "integer");
            assert_eq!(parameter["schema"]["minimum"], min);
            assert_eq!(parameter["schema"]["maximum"], maximum);
            assert_eq!(
                parameter["schema"]["default"], default,
                "{path} {name} default"
            );
        }
    }
    let search = doc["paths"]["/admin/users"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "search")
        .unwrap();
    assert!(search["description"]
        .as_str()
        .unwrap()
        .contains("maximum 254 Unicode characters"));
    for (schema_name, expected) in [
        (
            "SessionView",
            vec![
                "device_category",
                "created_at",
                "last_seen_at",
                "expires_at",
                "state",
            ],
        ),
        ("AuditIdentity", vec!["display_name", "email"]),
        (
            "AuditView",
            vec![
                "event_id",
                "happened_at",
                "actor_kind",
                "actor_user_id",
                "target_user_id",
                "action",
                "outcome",
                "reason",
                "before_role",
                "after_role",
                "before_status",
                "after_status",
                "actor_effective_role_at_event",
                "actor_current_identity",
                "target_current_identity",
            ],
        ),
    ] {
        let object = schema(&doc, schema_name);
        assert_keys(&object["properties"], &expected);
        for field in expected {
            assert!(
                requires(object, field),
                "{schema_name}.{field} is always present"
            );
        }
    }
    for (name, nullable_fields) in [
        ("SessionView", vec!["last_seen_at"]),
        ("AuditIdentity", vec!["display_name"]),
        (
            "AuditView",
            vec![
                "actor_user_id",
                "before_role",
                "after_role",
                "before_status",
                "after_status",
                "actor_effective_role_at_event",
                "actor_current_identity",
                "target_current_identity",
            ],
        ),
    ] {
        for field in nullable_fields {
            assert!(
                nullable(fields(schema(&doc, name), field).unwrap()),
                "{name}.{field} must allow null"
            );
        }
    }
    assert_eq!(
        schema(&doc, "AdminContext")["properties"]["available_operations"]["type"],
        "array"
    );
    assert_eq!(
        fields(schema(&doc, "AdminUserDetail"), "available_actions").unwrap()["type"],
        "array"
    );
    assert_eq!(
        schema(&doc, "AuditRoleSnapshot")["enum"],
        serde_json::json!(["user", "admin", "support", "owner"])
    );
}

#[test]
fn b01_operation_reference_openapi_contract_is_additive_and_typed() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let operation = &doc["paths"]["/admin/operation-references"]["post"];
    assert!(operation["security"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry.get("bearer_auth").is_some()));
    let body_schema = &operation["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        body_schema["$ref"],
        "#/components/schemas/OperationReferenceRequest"
    );
    let request_schema = schema(&doc, "OperationReferenceRequest");
    let variants = request_schema["oneOf"]
        .as_array()
        .expect("action alternatives");
    assert_eq!(
        variants.len(),
        3,
        "role, session and empty-action request alternatives"
    );
    let mut variant_names = BTreeSet::new();
    for variant in variants {
        let reference = variant["$ref"].as_str().expect("action alternative schema");
        let name = reference.rsplit('/').next().unwrap();
        variant_names.insert(name);
        let variant_schema = schema(&doc, name);
        for field in ["action", "target_user_id", "expected_target"] {
            assert!(
                requires(variant_schema, field),
                "request field {field} required"
            );
        }
        assert!(
            requires(variant_schema, "parameters"),
            "parameters is required for each action alternative"
        );
    }
    assert_eq!(
        variant_names,
        [
            "EmptyReferencePrepareInput",
            "RoleReferencePrepareInput",
            "SessionReferencePrepareInput"
        ]
        .into_iter()
        .collect()
    );
    for name in [
        "RoleConfirmationInput",
        "SessionConfirmationInput",
        "EmptyConfirmationInput",
    ] {
        let confirmation = schema(&doc, name);
        assert!(!requires(confirmation, "operation_reference"));
        assert_eq!(
            confirmation["properties"]["operation_reference"]["$ref"],
            "#/components/schemas/OperationReferenceInput"
        );
    }
    let reference = schema(&doc, "OperationReferenceInput");
    assert_keys(
        &reference["properties"],
        &["operation_id", "expires_at", "tag"],
    );
    for field in ["operation_id", "expires_at", "tag"] {
        assert!(
            requires(reference, field),
            "reference field {field} required"
        );
    }
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/OperationReferenceResponse"
    );
    let response_schema = schema(&doc, "OperationReferenceResponse");
    assert_eq!(
        response_schema["properties"]["data"]["$ref"],
        "#/components/schemas/OperationReferenceResult"
    );
    let response_schema = schema(&doc, "OperationReferenceResult");
    for field in ["operation_id", "expires_at", "tag"] {
        assert!(
            requires(response_schema, field),
            "response field {field} required"
        );
    }
    assert_eq!(
        fields(response_schema, "operation_id").unwrap()["format"],
        "uuid"
    );
    assert_eq!(
        fields(response_schema, "expires_at").unwrap()["format"],
        "date-time"
    );
    for definition in [reference, response_schema] {
        let tag = fields(definition, "tag").unwrap();
        assert_eq!(tag["pattern"], "^[0-9a-f]{64}$");
        assert_eq!(tag["minLength"], 64);
        assert_eq!(tag["maxLength"], 64);
    }
}

#[test]
fn s01_openapi_examples_match_s01_wire_contract() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let context = &schema(&doc, "ContextResponse")["example"]["data"];
    assert_keys(
        context,
        &[
            "actor_user_id",
            "assigned_role",
            "effective_role",
            "account_eligible",
            "session_assurance",
            "capabilities",
            "available_operations",
        ],
    );
    assert_eq!(context["assigned_role"], "user");
    assert_eq!(context["effective_role"], "owner");
    assert_eq!(context["account_eligible"], true);
    assert_eq!(
        context["session_assurance"],
        "local_password_totp_current_epoch"
    );
    assert_eq!(
        context["available_operations"],
        serde_json::json!(["change_role"])
    );
    let expected = [
        "access_administrative_panel",
        "list_users",
        "view_account_details",
        "send_password_recovery_email",
        "resend_email_verification",
        "view_third_party_sessions",
        "revoke_third_party_sessions",
        "suspend_accounts",
        "disable_accounts",
        "reactivate_accounts",
        "assign_admin_role",
        "assign_support_role",
        "view_administrative_audit",
    ];
    let actual: BTreeSet<_> = context["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(actual, expected.into_iter().collect());
    let account_keys = [
        "user_id",
        "email",
        "assigned_role",
        "status",
        "email_verified",
    ];
    let users = &schema(&doc, "UsersResponse")["example"]["data"];
    assert_keys(users, &["items", "total", "limit", "offset"]);
    assert_keys(&users["items"][0], &account_keys);
    let detail = &schema(&doc, "UserResponse")["example"]["data"];
    assert_keys(
        detail,
        &[
            "user_id",
            "email",
            "assigned_role",
            "status",
            "email_verified",
            "available_actions",
        ],
    );
    assert_eq!(detail["available_actions"], serde_json::json!([]));
    let sessions = &schema(&doc, "SessionsResponse")["example"]["data"];
    assert_keys(sessions, &["items", "has_more", "limit", "offset"]);
    assert_keys(
        &sessions["items"][0],
        &[
            "device_category",
            "created_at",
            "last_seen_at",
            "expires_at",
            "state",
        ],
    );
    assert!(sessions["items"][0]["last_seen_at"].is_null());
    let audit = &schema(&doc, "AuditResponse")["example"]["data"];
    assert_keys(audit, &["items", "has_more", "limit", "offset"]);
    assert_keys(
        &audit["items"][0],
        &[
            "event_id",
            "happened_at",
            "actor_kind",
            "actor_user_id",
            "target_user_id",
            "action",
            "outcome",
            "reason",
            "before_role",
            "after_role",
            "before_status",
            "after_status",
            "actor_effective_role_at_event",
            "actor_current_identity",
            "target_current_identity",
        ],
    );
    assert!(audit["items"][0]["actor_current_identity"].is_null());
    assert!(audit["items"][0]["target_current_identity"].is_null());
    let error = &schema(&doc, "AdminErrorResponse")["example"];
    assert_keys(error, &["status", "error"]);
    assert_keys(&error["error"], &["code", "message"]);
    assert_eq!(error["status"], "error");
    assert_eq!(error["error"]["code"], "ADMIN_INVALID_REQUEST");
}

fn matches_schema_subset(doc: &Value, definition: &Value, value: &Value) -> bool {
    if let Some(reference) = definition.get("$ref").and_then(Value::as_str) {
        let Some(name) = reference.strip_prefix("#/components/schemas/") else {
            return false;
        };
        return matches_schema_subset(doc, schema(doc, name), value);
    }
    for (key, all, exclusive) in [
        ("allOf", true, false),
        ("anyOf", false, false),
        ("oneOf", false, true),
    ] {
        if let Some(items) = definition.get(key).and_then(Value::as_array) {
            let matches = items
                .iter()
                .filter(|item| matches_schema_subset(doc, item, value))
                .count();
            if (all && matches != items.len())
                || (!all && matches == 0)
                || (exclusive && matches != 1)
            {
                return false;
            }
        }
    }
    if let Some(options) = definition.get("enum").and_then(Value::as_array) {
        if !options.contains(value) {
            return false;
        }
    }
    if let Some(kind) = definition.get("type") {
        let matches_type = |name: &str| match name {
            "null" => value.is_null(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            _ => false,
        };
        let accepted = kind.as_str().is_some_and(matches_type)
            || kind
                .as_array()
                .is_some_and(|values| values.iter().filter_map(Value::as_str).any(matches_type));
        if !accepted {
            return false;
        }
    }
    if let Some(object) = value.as_object() {
        if definition
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|required| {
                required
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|name| !object.contains_key(name))
            })
        {
            return false;
        }
        if definition.get("additionalProperties") == Some(&Value::Bool(false))
            && definition.get("properties").is_none()
            && !object.is_empty()
        {
            return false;
        }
        if let Some(properties) = definition.get("properties").and_then(Value::as_object) {
            for (name, item) in object {
                if let Some(property) = properties.get(name) {
                    if !matches_schema_subset(doc, property, item) {
                        return false;
                    }
                } else if definition.get("additionalProperties") == Some(&Value::Bool(false)) {
                    return false;
                }
            }
        }
    }
    if let Some(items) = value.as_array() {
        if definition
            .get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|max| items.len() > max as usize)
        {
            return false;
        }
        if let Some(item_schema) = definition.get("items") {
            if !items
                .iter()
                .all(|item| matches_schema_subset(doc, item_schema, item))
            {
                return false;
            }
        }
    }
    if let Some(number) = value.as_i64() {
        if definition
            .get("minimum")
            .and_then(Value::as_i64)
            .is_some_and(|min| number < min)
            || definition
                .get("maximum")
                .and_then(Value::as_i64)
                .is_some_and(|max| number > max)
        {
            return false;
        }
    }
    if let Some(text) = value.as_str() {
        if definition
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|min| text.chars().count() < min as usize)
            || definition
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|max| text.chars().count() > max as usize)
        {
            return false;
        }
        if definition.get("format") == Some(&Value::String("uuid".into()))
            && uuid::Uuid::parse_str(text).is_err()
        {
            return false;
        }
        if definition.get("format") == Some(&Value::String("date-time".into()))
            && chrono::DateTime::parse_from_rfc3339(text).is_err()
        {
            return false;
        }
    }
    true
}

#[test]
fn s01_openapi_full_dto_and_example_constraints() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for (name, expected) in [
        (
            "AdminContext",
            vec![
                "actor_user_id",
                "assigned_role",
                "effective_role",
                "account_eligible",
                "session_assurance",
                "capabilities",
                "available_operations",
            ],
        ),
        (
            "AdminAccount",
            vec![
                "user_id",
                "email",
                "assigned_role",
                "status",
                "email_verified",
            ],
        ),
        ("UsersPage", vec!["items", "total", "limit", "offset"]),
        ("SessionPage", vec!["items", "has_more", "limit", "offset"]),
        ("AuditPage", vec!["items", "has_more", "limit", "offset"]),
        ("AdminErrorDetail", vec!["code", "message"]),
        ("AdminErrorResponse", vec!["status", "error"]),
    ] {
        let object = schema(&doc, name);
        let mut properties = expected.clone();
        if name == "AdminErrorDetail" {
            properties.push("operation_id");
            assert!(!requires(object, "operation_id"));
        }
        assert_keys(&object["properties"], &properties);
        for field in expected {
            assert!(requires(object, field), "{name}.{field} required");
            assert!(
                !nullable(fields(object, field).unwrap()),
                "{name}.{field} must not be nullable"
            );
        }
    }
    for (wrapper, data) in [
        ("ContextResponse", "AdminContext"),
        ("UsersResponse", "UsersPage"),
        ("UserResponse", "AdminUserDetail"),
        ("SessionsResponse", "SessionPage"),
        ("AuditResponse", "AuditPage"),
    ] {
        assert_eq!(
            schema(&doc, wrapper)["properties"]["data"]["$ref"],
            format!("#/components/schemas/{data}")
        );
        assert!(
            matches_schema_subset(
                &doc,
                schema(&doc, wrapper),
                &schema(&doc, wrapper)["example"]
            ),
            "invalid example for {wrapper}"
        );
    }
    assert!(matches_schema_subset(
        &doc,
        schema(&doc, "AdminErrorResponse"),
        &schema(&doc, "AdminErrorResponse")["example"]
    ));
    for (path, expected) in [
        ("/admin/context", vec![]),
        ("/admin/users", vec!["search", "limit", "offset"]),
        ("/admin/users/{user_id}", vec!["user_id"]),
        (
            "/admin/users/{user_id}/sessions",
            vec!["user_id", "limit", "offset"],
        ),
        ("/admin/audit", vec!["target_user_id", "limit", "offset"]),
    ] {
        let operation = &doc["paths"][path]["get"];
        let actual: BTreeSet<_> = operation
            .get("parameters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(actual, expected.into_iter().collect(), "{path} parameters");
        if path.contains("{user_id}") {
            let p = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "user_id")
                .unwrap();
            assert_eq!(p["in"], "path");
            assert_eq!(p["required"], true);
            assert_eq!(p["schema"]["format"], "uuid");
        }
        let expected_codes: BTreeSet<_> = if path.contains("{user_id}") {
            ["200", "400", "401", "403", "404", "500", "503"]
                .into_iter()
                .collect()
        } else {
            ["200", "400", "401", "403", "500", "503"]
                .into_iter()
                .collect()
        };
        assert_eq!(
            keys(&operation["responses"]),
            expected_codes,
            "{path} statuses"
        );
        for (status, codes) in [
            ("400", vec!["ADMIN_INVALID_REQUEST"]),
            (
                "401",
                vec!["AUTH_REQUIRED", "SESSION_EXPIRED", "SESSION_REVOKED"],
            ),
            ("403", vec!["ADMIN_FORBIDDEN", "ADMIN_ASSURANCE_REQUIRED"]),
            ("500", vec!["ADMIN_INTERNAL_ERROR"]),
            ("503", vec!["ADMIN_SERVICE_UNAVAILABLE"]),
        ] {
            let description = operation["responses"][status]["description"]
                .as_str()
                .unwrap();
            for code in codes {
                assert!(description.contains(code), "{path} {status} missing {code}");
            }
        }
        if path.contains("{user_id}") {
            assert!(operation["responses"]["404"]["description"]
                .as_str()
                .unwrap()
                .contains("ADMIN_TARGET_NOT_FOUND"));
        }
    }
    assert_eq!(
        schema(&doc, "AdminContext")["properties"]["account_eligible"]["enum"],
        serde_json::json!([true])
    );
    for (name, expected) in [
        ("AssignedRole", vec!["user", "admin", "support"]),
        ("EffectiveRole", vec!["owner", "admin", "support"]),
        (
            "AccountStatus",
            vec![
                "active",
                "pending_verification",
                "disabled",
                "locked",
                "suspended",
            ],
        ),
        (
            "DeviceCategory",
            vec!["desktop", "mobile", "tablet", "unknown"],
        ),
        ("SessionState", vec!["active", "revoked"]),
        (
            "AdminSessionAssurance",
            vec!["local_password_totp_current_epoch"],
        ),
        ("AdminSuccessStatus", vec!["ok"]),
        ("AdminFailureStatus", vec!["error"]),
        ("AuditActorKind", vec!["user", "private_provisioner"]),
        ("AuditOutcome", vec!["success", "denied"]),
        (
            "AdminCapability",
            vec![
                "access_administrative_panel",
                "list_users",
                "view_account_details",
                "send_password_recovery_email",
                "resend_email_verification",
                "view_third_party_sessions",
                "revoke_third_party_sessions",
                "suspend_accounts",
                "disable_accounts",
                "reactivate_accounts",
                "assign_admin_role",
                "assign_support_role",
                "view_administrative_audit",
            ],
        ),
    ] {
        let actual: BTreeSet<_> = schema(&doc, name)["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(actual, expected.into_iter().collect(), "{name} enum");
    }
    for (name, field, kind) in [
        ("AdminContext", "account_eligible", "boolean"),
        ("AdminAccount", "email", "string"),
        ("AdminAccount", "email_verified", "boolean"),
        ("UsersPage", "items", "array"),
        ("UsersPage", "total", "integer"),
        ("UsersPage", "limit", "integer"),
        ("UsersPage", "offset", "integer"),
        ("SessionPage", "items", "array"),
        ("SessionPage", "has_more", "boolean"),
        ("AuditPage", "items", "array"),
        ("AuditPage", "has_more", "boolean"),
        ("AdminErrorDetail", "message", "string"),
    ] {
        assert_eq!(
            schema(&doc, name)["properties"][field]["type"],
            kind,
            "{name}.{field} type"
        );
    }
    assert!(requires(
        schema(&doc, "AdminUserDetail"),
        "available_actions"
    ));
    assert!(schema(&doc, "AdminUserDetail")["allOf"]
        .as_array()
        .unwrap()
        .iter()
        .any(|part| part["$ref"] == "#/components/schemas/AdminAccount"));
    let audit_parameter = doc["paths"]["/admin/audit"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "target_user_id")
        .unwrap();
    assert_eq!(audit_parameter["in"], "query");
    assert_eq!(audit_parameter["required"], false);
    assert_eq!(audit_parameter["schema"]["format"], "uuid");
    let codes: BTreeSet<_> = schema(&doc, "AdminErrorCode")["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            "ADMIN_INVALID_REQUEST",
            "AUTH_REQUIRED",
            "SESSION_EXPIRED",
            "SESSION_REVOKED",
            "ADMIN_FORBIDDEN",
            "ADMIN_ASSURANCE_REQUIRED",
            "ADMIN_TARGET_NOT_FOUND",
            "ADMIN_CONFIRMATION_FAILED",
            "ADMIN_PROOF_INVALID",
            "ADMIN_PROOF_CONSUMED",
            "ADMIN_PROOF_EXPIRED",
            "ADMIN_STATE_CONFLICT",
            "ADMIN_OPERATION_CONFLICT",
            "ADMIN_TARGET_INELIGIBLE",
            "ADMIN_RATE_LIMITED",
            "ADMIN_OPERATION_UNAVAILABLE",
            "ADMIN_OUTCOME_UNKNOWN",
            "ADMIN_SERVICE_UNAVAILABLE",
            "ADMIN_INTERNAL_ERROR"
        ]
        .into_iter()
        .collect()
    );
}

#[path = "support/auth_closure.rs"]
mod auth_closure;

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_openapi_actual_http_responses_match_documented_subset() {
    use api::common::{crypto, email::DynEmailSender, jwt::encode_access_token};
    use api::{build_app, config::AppConfig, AppState};
    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tower::ServiceExt;
    use uuid::Uuid;

    async fn read(app: &axum::Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let mut request = builder.body(Body::empty()).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            45124,
        )));
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()["cache-control"], "private, no-store");
        let status = response.status();
        let value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        (status, value)
    }

    let pools = auth_closure::try_pools(4)
        .await
        .expect("isolated setup and runtime pools");
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let jwt_secret = "isolated-s01-openapi-response-test-secret";
    let key = crypto::totp::parse_totp_key_hex(key_hex).unwrap();
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password("Isolated-S01-Openapi-Password-42").unwrap();
    let admin = Uuid::new_v4();
    let admin_session = Uuid::new_v4();
    let target = Uuid::new_v4();
    let target_session = Uuid::new_v4();
    for (id, role) in [(admin, "admin"), (target, "user")] {
        sqlx::query("INSERT INTO public.users (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) VALUES ($1,$2,$3,'active',clock_timestamp(),$4,clock_timestamp()-INTERVAL '10 seconds',$5)")
            .bind(id).bind(format!("{id}@example.test")).bind(role).bind(&password_hash).bind(&encrypted).execute(&pools.setup).await.unwrap();
    }
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+INTERVAL '1 hour','password',clock_timestamp()-INTERVAL '2 seconds','totp',clock_timestamp()-INTERVAL '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(admin_session).bind(admin).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')")
        .bind(target_session).bind(target).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.administrative_audit_events (actor_kind,actor_user_id,actor_effective_role,target_user_id,action,outcome,reason,correlation_id) VALUES ('user',$1,'admin',$2,'role_changed','denied','unauthorized',$3)")
        .bind(admin).bind(target).bind(Uuid::new_v4()).execute(&pools.setup).await.unwrap();
    let token = encode_access_token(jwt_secret, admin, admin_session, 3600).unwrap();
    let ordinary = encode_access_token(jwt_secret, target, target_session, 3600).unwrap();
    let app = build_app(AppState::new(
        AppConfig {
            jwt_access_secret: jwt_secret.into(),
            totp_encryption_key: key_hex.into(),
            email_provider: "disabled".into(),
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        },
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for (path, response_schema) in [
        ("/admin/context".to_owned(), "ContextResponse"),
        (format!("/admin/users?search={target}"), "UsersResponse"),
        (format!("/admin/users/{target}"), "UserResponse"),
        (
            format!("/admin/users/{target}/sessions"),
            "SessionsResponse",
        ),
        (
            format!("/admin/audit?target_user_id={target}"),
            "AuditResponse",
        ),
    ] {
        let (status, body) = read(&app, &path, Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        match response_schema {
            "ContextResponse" => assert_eq!(body["data"]["actor_user_id"], admin.to_string()),
            "UsersResponse" => {
                assert_eq!(body["data"]["total"], 1);
                assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);
                assert_eq!(body["data"]["items"][0]["user_id"], target.to_string());
            }
            "UserResponse" => assert_eq!(body["data"]["user_id"], target.to_string()),
            "SessionsResponse" => {
                assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);
                assert!(body["data"]["items"][0]["last_seen_at"].is_null());
            }
            "AuditResponse" => {
                assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);
                assert_eq!(
                    body["data"]["items"][0]["target_user_id"],
                    target.to_string()
                );
                assert!(body["data"]["items"][0]["actor_current_identity"].is_null());
                assert!(body["data"]["items"][0]["target_current_identity"].is_object());
            }
            _ => unreachable!(),
        }
        assert!(
            matches_schema_subset(&doc, schema(&doc, response_schema), &body),
            "actual {path} response violates documented constraints"
        );
    }
    for (path, bearer, status, code) in [
        (
            "/admin/context".to_owned(),
            None,
            StatusCode::UNAUTHORIZED,
            "AUTH_REQUIRED",
        ),
        (
            "/admin/users?limit=0".to_owned(),
            Some(token.as_str()),
            StatusCode::BAD_REQUEST,
            "ADMIN_INVALID_REQUEST",
        ),
        (
            "/admin/context".to_owned(),
            Some(ordinary.as_str()),
            StatusCode::FORBIDDEN,
            "ADMIN_FORBIDDEN",
        ),
        (
            format!("/admin/users/{}", Uuid::new_v4()),
            Some(token.as_str()),
            StatusCode::NOT_FOUND,
            "ADMIN_TARGET_NOT_FOUND",
        ),
    ] {
        let (actual, body) = read(&app, &path, bearer).await;
        assert_eq!(actual, status, "{path}");
        assert_eq!(body["error"]["code"], code);
        assert!(matches_schema_subset(
            &doc,
            schema(&doc, "AdminErrorResponse"),
            &body
        ));
    }
}

#[test]
fn s02_openapi_mutation_contracts_and_stage_boundary() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for (path, method, request, response) in [
        (
            "/admin/confirmations",
            "post",
            Some("ConfirmationInput"),
            "ConfirmationResponse",
        ),
        (
            "/admin/operation-references",
            "post",
            Some("OperationReferenceRequest"),
            "OperationReferenceResponse",
        ),
        (
            "/admin/users/{user_id}/role",
            "patch",
            Some("RoleChangeInput"),
            "OperationResponse",
        ),
        (
            "/admin/operations/{operation_id}",
            "get",
            None,
            "OperationResponse",
        ),
    ] {
        let operation = &doc["paths"][path][method];
        assert!(operation.is_object(), "missing S02 route");
        assert!(operation["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.get("bearer_auth").is_some()));
        let response_schema =
            &operation["responses"]["200"]["content"]["application/json"]["schema"];
        let expected = format!("#/components/schemas/{response}");
        if path == "/admin/operations/{operation_id}" {
            assert!(
                response_schema["anyOf"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|variant| variant["$ref"] == expected),
                "the legacy C08 response remains an exact documented variant"
            );
        } else {
            assert_eq!(response_schema["$ref"], expected);
        }
        if let Some(request) = request {
            assert_eq!(
                operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{request}")
            );
        } else {
            assert!(operation.get("requestBody").is_none());
        }
        for status in ["400", "401", "403", "500", "503"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/AdminErrorResponse"
            );
        }
    }
    for (name, fields_expected) in [
        (
            "RoleConfirmationInput",
            vec![
                "action",
                "target_user_id",
                "expected_target",
                "password",
                "totp_code",
                "parameters",
                "operation_reference",
            ],
        ),
        (
            "RoleChangeInput",
            vec![
                "operation_id",
                "expected_target",
                "proof",
                "previous_role",
                "new_role",
            ],
        ),
        ("ProofInput", vec!["proof_id", "proof_secret"]),
        (
            "ConfirmationResult",
            vec!["proof_id", "proof_secret", "expires_at"],
        ),
        (
            "OperationResult",
            vec!["operation_id", "outcome", "dispatch_state"],
        ),
    ] {
        let value = schema(&doc, name);
        assert_keys(&value["properties"], &fields_expected);
        for field in fields_expected {
            if name == "OperationResult" && field == "dispatch_state"
                || name == "RoleConfirmationInput" && field == "operation_reference"
            {
                assert!(!requires(value, field));
            } else {
                assert!(requires(value, field), "{name}.{field} required");
            }
        }
    }
    for (name, field) in [
        ("RoleConfirmationInput", "password"),
        ("RoleConfirmationInput", "totp_code"),
        ("SessionConfirmationInput", "password"),
        ("SessionConfirmationInput", "totp_code"),
        ("EmptyConfirmationInput", "password"),
        ("EmptyConfirmationInput", "totp_code"),
        ("ProofInput", "proof_secret"),
    ] {
        assert_eq!(schema(&doc, name)["properties"][field]["writeOnly"], true);
    }
    let parameter_refs: BTreeSet<_> = schema(&doc, "ConfirmationInput")["oneOf"]
        .as_array()
        .expect("parameter shape union")
        .iter()
        .filter_map(|value| value["$ref"].as_str())
        .collect();
    assert_eq!(
        parameter_refs,
        [
            "#/components/schemas/RoleConfirmationInput",
            "#/components/schemas/SessionConfirmationInput",
            "#/components/schemas/EmptyConfirmationInput"
        ]
        .into_iter()
        .collect()
    );
    let valid_role = serde_json::json!({"action":"change_role","target_user_id":"22222222-2222-4222-8222-222222222222","expected_target":{"assigned_role":"user","status":"active","email_verified":true,"email":"target@example.test"},"password":"synthetic password","totp_code":"123456","parameters":{"previous_role":"user","new_role":"admin"}});
    assert!(matches_schema_subset(
        &doc,
        schema(&doc, "ConfirmationInput"),
        &valid_role
    ));
    for (action, parameters, accepted) in [
        (
            "change_role",
            serde_json::json!({"previous_role":"user","new_role":"admin"}),
            true,
        ),
        ("change_role", serde_json::json!({}), false),
        (
            "change_role",
            serde_json::json!({"management_id":"33333333-3333-4333-8333-333333333333"}),
            false,
        ),
        (
            "revoke_session",
            serde_json::json!({"management_id":"33333333-3333-4333-8333-333333333333"}),
            true,
        ),
        (
            "revoke_session",
            serde_json::json!({"previous_role":"user","new_role":"admin"}),
            false,
        ),
        ("suspend_account", serde_json::json!({}), true),
        (
            "suspend_account",
            serde_json::json!({"previous_role":"user","new_role":"admin"}),
            false,
        ),
    ] {
        let mut candidate = valid_role.clone();
        candidate["action"] = Value::String(action.into());
        candidate["parameters"] = parameters;
        assert_eq!(
            matches_schema_subset(&doc, schema(&doc, "ConfirmationInput"), &candidate),
            accepted,
            "action and parameter schemas correlate for {action}"
        );
    }
    let mut unknown = valid_role.clone();
    unknown["parameters"]["unexpected"] = Value::Bool(true);
    assert!(!matches_schema_subset(
        &doc,
        schema(&doc, "ConfirmationInput"),
        &unknown
    ));
    let mut owner_role = valid_role.clone();
    owner_role["parameters"]["new_role"] = Value::String("owner".into());
    assert!(!matches_schema_subset(
        &doc,
        schema(&doc, "ConfirmationInput"),
        &owner_role
    ));
    assert_keys(
        &schema(&doc, "RoleParameters")["properties"],
        &["previous_role", "new_role"],
    );
    assert_keys(
        &schema(&doc, "SessionParameters")["properties"],
        &["management_id"],
    );
    let empty = schema(&doc, "EmptyParameters");
    assert!(empty["properties"]
        .as_object()
        .is_none_or(|value| value.is_empty()));
    assert_eq!(empty["additionalProperties"], false);
    assert_eq!(
        schema(&doc, "OperationOutcome")["enum"],
        serde_json::json!(["committed", "unknown"])
    );
}

#[test]
fn s03_openapi_paths_and_minimized_management_projection() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for path in [
        "/admin/users/{user_id}/suspend",
        "/admin/users/{user_id}/disable",
        "/admin/users/{user_id}/reactivate",
        "/admin/users/{user_id}/sessions/{management_id}/revoke",
    ] {
        let operation = &doc["paths"][path]["post"];
        assert_eq!(
            operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/MutationInput"
        );
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/OperationResponse"
        );
        assert!(operation["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.get("bearer_auth").is_some()));
    }
    let operation = &doc["paths"]["/admin/users/{user_id}/manageable-sessions"]["get"];
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ManageableSessionsResponse"
    );
    let properties = schema(&doc, "ManageableSessionView")["properties"]
        .as_object()
        .unwrap();
    let actual: BTreeSet<_> = properties.keys().map(String::as_str).collect();
    assert_eq!(
        actual,
        [
            "management_id",
            "device_category",
            "created_at",
            "last_seen_at",
            "expires_at",
            "state"
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(schema(&doc, "MutationInput")["additionalProperties"], false);
}

#[test]
fn s04_durable_mail_contract_and_public_dispatch_states() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for path in [
        "/admin/users/{user_id}/password-recovery",
        "/admin/users/{user_id}/email-verification",
    ] {
        let operation = &doc["paths"][path]["post"];
        assert_eq!(
            operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/MutationInput"
        );
        assert_eq!(
            operation["responses"]["202"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/EmailAcceptanceResponse"
        );
        assert!(operation["responses"].get("200").is_none());
        let forbidden = operation["responses"]["403"]["description"]
            .as_str()
            .expect("403 response description");
        let conflict = operation["responses"]["409"]["description"]
            .as_str()
            .expect("409 response description");
        assert!(forbidden.contains("ADMIN_PROOF_INVALID"), "{path} 403");
        assert!(
            !forbidden.contains("ADMIN_PROOF_CONSUMED"),
            "{path} consumed proofs are conflicts"
        );
        assert!(
            conflict.contains("ADMIN_PROOF_CONSUMED"),
            "{path} 409 must document consumed proofs"
        );
        for status in [
            "400", "401", "403", "404", "409", "410", "422", "429", "500", "503",
        ] {
            assert!(
                operation["responses"][status].is_object(),
                "{path} {status}"
            );
        }
    }
    assert_eq!(
        schema(&doc, "DispatchState")["enum"],
        serde_json::json!([
            "pending",
            "submitted",
            "failed",
            "dispatch_unknown",
            "cancelled"
        ])
    );
    assert_eq!(
        schema(&doc, "DurableAcceptance")["enum"],
        serde_json::json!(["durable"])
    );
    assert_keys(
        &schema(&doc, "EmailAcceptance")["properties"],
        &["operation_id", "acceptance", "dispatch_state"],
    );
    assert!(!requires(schema(&doc, "OperationResult"), "dispatch_state"));
}

#[test]
fn b02a_openapi_documents_versioned_preparation_and_owned_recovery() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    for (path, method) in [
        ("/admin/operation-references/v2", "post"),
        ("/admin/operations", "get"),
        ("/admin/operations/{operation_id}", "get"),
    ] {
        let operation = &doc["paths"][path][method];
        assert!(operation["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.get("bearer_auth").is_some()));
        assert!(operation["responses"]["200"]["content"]["application/json"]["schema"].is_object());
        for status in ["400", "401", "403", "503"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/AdminErrorResponse"
            );
        }
    }
    let receipt = &doc["paths"]["/admin/operations/{operation_id}"]["get"];
    let alternatives = receipt["responses"]["200"]["content"]["application/json"]["schema"]
        ["anyOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|variant| variant["$ref"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        alternatives,
        [
            "#/components/schemas/OperationResponse",
            "#/components/schemas/VersionedOperationResponse",
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        schema(&doc, "VersionedOperationStatus")["oneOf"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let prepare = &doc["paths"]["/admin/operation-references/v2"]["post"];
    assert_eq!(
        prepare["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/OperationReferenceRequest"
    );
    assert!(prepare["responses"]["409"].is_object());
    assert!(prepare["responses"]["429"].is_object());
    let list = &doc["paths"]["/admin/operations"]["get"];
    let parameters = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        parameters,
        [
            "version",
            "view",
            "limit",
            "after_registered_at",
            "after_operation_id"
        ]
        .into_iter()
        .collect()
    );
    assert!(
        doc["paths"]["/admin/operations"].get("post").is_none(),
        "M1 does not add terminal resolution"
    );
}

#[test]
fn b02b_openapi_versioned_confirmation_and_resolution_are_explicit() {
    let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let confirm = &doc["paths"]["/admin/confirmations/v2"]["post"];
    assert_eq!(
        confirm["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ConfirmationInput"
    );
    let resolve = &doc["paths"]["/admin/operations/{operation_id}/resolve"]["post"];
    assert_eq!(
        resolve["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/VersionedOperationResponse"
    );
    assert!(resolve.get("requestBody").is_none());
    for endpoint in [confirm, resolve] {
        assert!(endpoint["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.get("bearer_auth").is_some()));
        assert!(endpoint["responses"]["503"].is_object());
    }
}
