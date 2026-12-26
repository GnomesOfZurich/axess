// The owner of a document does everything with it.
permit (principal, action, resource)
when { resource.owner == principal };

// A viewer reads every document the provider returns. A provider that serves
// several tenants needs the `forbid` of "Tenant isolation" beside this.
permit (
    principal in MyApp::Role::"viewer",
    action == MyApp::Action::"View",
    resource
);

// Nobody deletes without a second factor, the owner included.
forbid (principal, action == MyApp::Action::"Delete", resource)
unless { context.mfa_verified };
