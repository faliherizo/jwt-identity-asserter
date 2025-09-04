package ca.qc.gouv.msp.amp.security;

import weblogic.security.spi.*;

import javax.security.auth.Subject;
import java.util.Map;

public class JwtIdentityAsserter implements IdentityAsserterV2 {

    @Override
    public String[] getSupportedTypes() {
        return new String[] { "Custom-JWT" }; // Nom exact à configurer dans WebLogic
    }

    @Override
    public void assertIdentity(String tokenType, Object token, ContextHandler handler, Subject subject) throws IdentityAssertionException {
        try {
            String jwt = new String((byte[]) token);
            
            // ✅ Exemple simplifié : parser le JWT (utiliser Nimbus JWT / jjwt en vrai)
            String username = parseJwt(jwt); 
            
            if (username == null) {
                throw new IdentityAssertionException("Token invalide");
            }

            // ✅ Crée l'utilisateur dans le JAAS Subject
            weblogic.security.principal.WLSUserImpl user = new weblogic.security.principal.WLSUserImpl(username);
            subject.getPrincipals().add(user);

            // ⚡ On peut aussi ajouter des groupes ici si nécessaire
            subject.getPrincipals().add(new weblogic.security.principal.WLSGroupImpl("mia_users_group"));

        } catch (Exception e) {
            throw new IdentityAssertionException("Erreur d'assertion JWT", e);
        }
    }

    private String parseJwt(String jwt) {
        // ⚡ Pseudo code : décoder le payload du JWT
        // En prod → utiliser Nimbus ou io.jsonwebtoken
        if (jwt.contains("sub:")) {
            return jwt.split("sub:")[1];
        }
        return null;
    }
}
