package zerotrust

import rego.v1

default allow := false

# Allow any authenticated user with a valid tenant_id to read standard domain resources or submit/list JIT requests
allow if {
    input.tenantId != ""
    input.method == "GET"
    startswith(input.path, "/api/v1/domain/resource")
}

allow if {
    input.tenantId != ""
    input.path == "/api/v1/jit/requests"
    input.method in ["GET", "POST"]
}

# JIT approval / denial requires APPROVER or SEC_ADMIN
allow if {
    input.tenantId != ""
    startswith(input.path, "/api/v1/jit/requests/")
    input.method == "POST"
    some role in input.roles
    role in ["APPROVER", "SEC_ADMIN"]
}

# Privileged domain action requires JIT_ELEVATED or SEC_ADMIN
allow if {
    input.tenantId != ""
    startswith(input.path, "/api/v1/domain/admin-action")
    some role in input.roles
    role in ["JIT_ELEVATED", "SEC_ADMIN"]
}

# Audit timeline and chain verification require AUDITOR or SEC_ADMIN
allow if {
    input.tenantId != ""
    startswith(input.path, "/api/v1/audit/")
    some role in input.roles
    role in ["AUDITOR", "SEC_ADMIN"]
}

# Session kill switch requires SEC_ADMIN (list revocations allowed for AUDITOR/SEC_ADMIN)
allow if {
    input.tenantId != ""
    input.path == "/api/v1/sessions/revoke"
    input.method == "POST"
    "SEC_ADMIN" in input.roles
}

allow if {
    input.tenantId != ""
    input.path == "/api/v1/sessions/revocations"
    input.method == "GET"
    some role in input.roles
    role in ["AUDITOR", "SEC_ADMIN"]
}
