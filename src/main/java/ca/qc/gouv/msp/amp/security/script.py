connect('weblogic','motdepasse','t3://localhost:7001')

realm = cmo.getSecurityConfiguration().getDefaultRealm()

# Créer un nouveau Authentication Provider
prov = realm.createAuthenticationProvider('JwtAsserterProvider',
    'weblogic.security.providers.authentication.IdentityAsserter',
    'Custom')

prov.setClassName('ca.qc.gouv.msp.security.JwtIdentityAsserter')
prov.setActiveTypes(['Custom-JWT'])
prov.setControlFlag('SUFFICIENT')

save()
activate()
disconnect()