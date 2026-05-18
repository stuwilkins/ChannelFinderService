package org.phoebus.channelfinder.configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;

class OidcUserAuthoritiesMapperTest {

  private final OidcUserAuthoritiesMapper mapper = new OidcUserAuthoritiesMapper("roles");

  @Test
  void mapsRolesClaimToUppercaseRoleAuthorities() {
    OidcIdToken idToken =
        new OidcIdToken(
            "token",
            Instant.now(),
            Instant.now().plusSeconds(60),
            Map.of("sub", "alice", "roles", List.of("cf-admins", "cf-channels")));
    OidcUserAuthority input = new OidcUserAuthority(idToken);

    Set<String> mapped =
        mapper.mapAuthorities(List.of(input)).stream()
            .map(GrantedAuthority::getAuthority)
            .collect(Collectors.toSet());

    assertTrue(mapped.contains("ROLE_CF-ADMINS"), "missing ROLE_CF-ADMINS: " + mapped);
    assertTrue(mapped.contains("ROLE_CF-CHANNELS"), "missing ROLE_CF-CHANNELS: " + mapped);
  }

  @Test
  void scalarStringClaimBecomesSingleAuthority() {
    OidcIdToken idToken =
        new OidcIdToken(
            "token",
            Instant.now(),
            Instant.now().plusSeconds(60),
            Map.of("sub", "alice", "roles", "operator"));
    OidcUserAuthority input = new OidcUserAuthority(idToken);

    Set<String> mapped =
        mapper.mapAuthorities(List.of(input)).stream()
            .map(GrantedAuthority::getAuthority)
            .collect(Collectors.toSet());

    assertTrue(mapped.contains("ROLE_OPERATOR"), "missing ROLE_OPERATOR: " + mapped);
  }

  @Test
  void missingClaimResultsInNoExtraAuthorities() {
    OidcIdToken idToken =
        new OidcIdToken(
            "token", Instant.now(), Instant.now().plusSeconds(60), Map.of("sub", "alice"));
    OidcUserAuthority input = new OidcUserAuthority(idToken);

    var mapped = mapper.mapAuthorities(List.of(input));

    // The original authority is preserved; no additional ROLE_* added.
    assertEquals(1, mapped.size());
    assertEquals(input, mapped.iterator().next());
  }

  @Test
  void respectsCustomClaimName() {
    OidcUserAuthoritiesMapper groupMapper = new OidcUserAuthoritiesMapper("groups");
    OidcIdToken idToken =
        new OidcIdToken(
            "token",
            Instant.now(),
            Instant.now().plusSeconds(60),
            Map.of("sub", "alice", "groups", List.of("g1", "g2"), "roles", List.of("ignored")));
    OidcUserAuthority input = new OidcUserAuthority(idToken);

    Set<String> mapped =
        groupMapper.mapAuthorities(List.of(input)).stream()
            .map(GrantedAuthority::getAuthority)
            .collect(Collectors.toSet());

    assertTrue(mapped.contains("ROLE_G1"));
    assertTrue(mapped.contains("ROLE_G2"));
    assertTrue(
        mapped.stream().noneMatch(a -> a.contains("IGNORED")), "should not consult roles claim");
  }

  @Test
  void preservesIncomingAuthorities() {
    OidcIdToken idToken =
        new OidcIdToken(
            "token",
            Instant.now(),
            Instant.now().plusSeconds(60),
            Map.of("sub", "alice", "roles", List.of("cf-admins")));
    OidcUserAuthority oidc = new OidcUserAuthority(idToken);
    SimpleGrantedAuthority scope = new SimpleGrantedAuthority("SCOPE_openid");

    Set<String> mapped =
        mapper.mapAuthorities(List.of(oidc, scope)).stream()
            .map(GrantedAuthority::getAuthority)
            .collect(Collectors.toSet());

    assertTrue(mapped.contains("ROLE_CF-ADMINS"));
    assertTrue(mapped.contains("SCOPE_openid"));
  }
}
