package sentinelone

type User struct {
	Email      string `json:"email"`
	Scope      string `json:"scope"`
	ID         string `json:"id"`
	ScopeRoles []Role `json:"scopeRoles"`
	FullName   string `json:"fullName"`
	// UNVERIFIED (Phase 0 Q2, Q8): not confirmed to be returned by the API; nil/empty when absent.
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
	// UNVERIFIED (Phase 0 Q4): siteName is assumed to be set only on site-level scopeRoles entries.
	SiteName string `json:"siteName,omitempty"`
	RoleName string `json:"roleName,omitempty"`
	RoleID   string `json:"roleId,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
}

// ScopeRoleAssignment is the {id, roleId} pair sent when writing a user's scopeRoles.
type ScopeRoleAssignment struct {
	ID     string `json:"id"`
	RoleID string `json:"roleId"`
}

// CreateUserRequest is the POST /users payload.
// UNVERIFIED (Phase 0 Q1): field names and the scope + scopeRoles shape are not confirmed.
type CreateUserRequest struct {
	Email      string                `json:"email"`
	FullName   string                `json:"fullName"`
	Scope      string                `json:"scope"`
	ScopeRoles []ScopeRoleAssignment `json:"scopeRoles"`
}

// UpdateUserRequest is the PUT /users/{id} payload.
// UNVERIFIED (Phase 0 Q3): scopeRoles is assumed to replace the user's whole assignment list.
type UpdateUserRequest struct {
	ScopeRoles []ScopeRoleAssignment `json:"scopeRoles"`
}
