{
  "realm": "labo",
  "enabled": true,
  "groups": [{"name": "ghost-analysts"}, {"name": "ghost-admins"}],
  "users": [
    {"username": "analyste", "enabled": true, "email": "analyste@labo.test", "emailVerified": true, "firstName": "Ana", "lastName": "Lyste",
     "credentials": [{"type": "password", "value": "@USER_PASSWORD@", "temporary": false}], "groups": ["/ghost-analysts"]},
    {"username": "intrus", "enabled": true, "email": "intrus@labo.test", "emailVerified": true, "firstName": "In", "lastName": "Trus",
     "credentials": [{"type": "password", "value": "@USER_PASSWORD@", "temporary": false}], "groups": []},
    {"username": "chef", "enabled": true, "email": "chef@labo.test", "emailVerified": true, "firstName": "Chef", "lastName": "Labo",
     "credentials": [{"type": "password", "value": "@USER_PASSWORD@", "temporary": false}], "groups": ["/ghost-admins"]}
  ],
  "clients": [{
    "clientId": "ghost-console", "enabled": true, "protocol": "openid-connect", "publicClient": false,
    "secret": "@CLIENT_SECRET@", "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
    "redirectUris": ["https://127.0.0.1:18770/api/sso/callback"], "webOrigins": ["https://127.0.0.1:18770"],
    "attributes": {"pkce.code.challenge.method": "S256"},
    "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
      "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}]
  }]
}
