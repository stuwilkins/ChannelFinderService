package org.phoebus.channelfinder.configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Unit tests for {@link WebSecurityConfig#uppercasingAuthoritiesConverter(String, String)} — the
 * JWT → authorities converter used by the OAuth2 resource server. Mirrors the behavior verified for
 * the OIDC mapper so JWT-authenticated callers and OIDC-authenticated browser users land on the
 * same {@code ROLE_<UPPER>} authority shape consumed by {@code AuthorizationService}.
 */
class JwtUppercasingConverterTest {

  private static Jwt jwt(Map<String, Object> claims) {
    return new Jwt(
        "token", Instant.now(), Instant.now().plusSeconds(60), Map.of("alg", "none"), claims);
  }

  private static Set<String> authorityStrings(Collection<GrantedAuthority> authorities) {
    return authorities.stream().map(GrantedAuthority::getAuthority).collect(Collectors.toSet());
  }

  @Test
  void mapsListClaimToUppercaseRoleAuthorities() {
    Converter<Jwt, Collection<GrantedAuthority>> converter =
        WebSecurityConfig.uppercasingAuthoritiesConverter("roles", "ROLE_");
    Jwt token = jwt(Map.of("sub", "alice", "roles", List.of("cf-admins", "cf-channels")));

    Set<String> mapped = authorityStrings(converter.convert(token));

    assertTrue(mapped.contains("ROLE_CF-ADMINS"), "missing ROLE_CF-ADMINS: " + mapped);
    assertTrue(mapped.contains("ROLE_CF-CHANNELS"), "missing ROLE_CF-CHANNELS: " + mapped);
    assertEquals(2, mapped.size(), "unexpected authorities: " + mapped);
  }

  @Test
  void scalarStringClaimBecomesSingleAuthority() {
    Converter<Jwt, Collection<GrantedAuthority>> converter =
        WebSecurityConfig.uppercasingAuthoritiesConverter("roles", "ROLE_");
    Jwt token = jwt(Map.of("sub", "alice", "roles", "operator"));

    Set<String> mapped = authorityStrings(converter.convert(token));

    assertTrue(mapped.contains("ROLE_OPERATOR"), "missing ROLE_OPERATOR: " + mapped);
  }

  @Test
  void missingClaimResultsInNoAuthorities() {
    Converter<Jwt, Collection<GrantedAuthority>> converter =
        WebSecurityConfig.uppercasingAuthoritiesConverter("roles", "ROLE_");
    Jwt token = jwt(Map.of("sub", "alice"));

    Collection<GrantedAuthority> mapped = converter.convert(token);

    assertEquals(0, mapped.size(), "expected no authorities, got: " + mapped);
  }

  @Test
  void respectsCustomClaimName() {
    Converter<Jwt, Collection<GrantedAuthority>> converter =
        WebSecurityConfig.uppercasingAuthoritiesConverter("groups", "ROLE_");
    Jwt token =
        jwt(Map.of("sub", "alice", "groups", List.of("g1", "g2"), "roles", List.of("ignored")));

    Set<String> mapped = authorityStrings(converter.convert(token));

    assertTrue(mapped.contains("ROLE_G1"), "missing ROLE_G1: " + mapped);
    assertTrue(mapped.contains("ROLE_G2"), "missing ROLE_G2: " + mapped);
    assertTrue(
        mapped.stream().noneMatch(a -> a.contains("IGNORED")),
        "should not consult roles claim: " + mapped);
  }

  @Test
  void respectsCustomPrefix() {
    Converter<Jwt, Collection<GrantedAuthority>> converter =
        WebSecurityConfig.uppercasingAuthoritiesConverter("roles", "AUTH_");
    Jwt token = jwt(Map.of("sub", "alice", "roles", List.of("cf-admins")));

    Set<String> mapped = authorityStrings(converter.convert(token));

    assertTrue(mapped.contains("AUTH_CF-ADMINS"), "missing AUTH_CF-ADMINS: " + mapped);
    assertTrue(
        mapped.stream().noneMatch(a -> a.startsWith("ROLE_")),
        "should not double-prefix with ROLE_: " + mapped);
  }
}
