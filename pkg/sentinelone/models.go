package sentinelone

type User struct {
	Email      string `json:"email"`
	Scope      string `json:"scope"`
	ID         string `json:"id"`
	ScopeRoles []Role `json:"scopeRoles"`
	FullName   string `json:"fullName"`
	// IsActive and Source may be absent from the response.
	IsActive *bool  `json:"isActive,omitempty"`
	Source   string `json:"source,omitempty"`
}

type ServiceUser struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Name        string `json:"name"`
	ScopeRoles  []Role `json:"scopeRoles"`
	Scope       string `json:"scope"`
}

type Account struct {
	AccountType string `json:"accountType"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	IsDefault   bool   `json:"isDefault"`
}

type Site struct {
	Description string `json:"description"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	SiteType    string `json:"siteType"`
	AccountID   string `json:"accountId"`
}

// Combination of predefined role and scope role.
// In a scopeRoles entry, ID is the account or site ID the role is held on.
type Role struct {
	AccountName string `json:"accountName,omitempty"`
	// SiteName is expected only on site-level scopeRoles entries. The public API spec doesn't document it.
	SiteName string `json:"siteName,omitempty"`
	RoleName string `json:"roleName,omitempty"`
	RoleID   string `json:"roleId,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	// PredefinedRole is set only by the roles endpoint, on roles that SentinelOne provides.
	PredefinedRole bool `json:"predefinedRole,omitempty"`
}

// ScopeRoleAssignment is the {id, roleId} pair sent when writing a user's scopeRoles.
type ScopeRoleAssignment struct {
	ID     string `json:"id"`
	RoleID string `json:"roleId"`
}

// CreateUserRequest is the POST /users payload.
type CreateUserRequest struct {
	Email      string                `json:"email"`
	FullName   string                `json:"fullName"`
	Scope      string                `json:"scope"`
	ScopeRoles []ScopeRoleAssignment `json:"scopeRoles"`
}

// UpdateUserRequest is the PUT /users/{id} and PUT /service-users/{id} payload. ScopeRoles replaces the user's whole assignment list.
// Scope is tenant, account or site. The API requires it for console users.
type UpdateUserRequest struct {
	Scope      string                `json:"scope"`
	ScopeRoles []ScopeRoleAssignment `json:"scopeRoles"`
}

// deleteResult is the DELETE /users/{id} response data. Success is nil when the body doesn't carry it.
type deleteResult struct {
	Success *bool `json:"success"`
}

// dataEnvelope wraps write request bodies as {"data": {...}}.
type dataEnvelope[T any] struct {
	Data T `json:"data"`
}

// singleResponse is a single-object response: {"data": {...}} or {"errors": [...]}.
type singleResponse[T any] struct {
	ErrorResponse
	Data T `json:"data"`
}
