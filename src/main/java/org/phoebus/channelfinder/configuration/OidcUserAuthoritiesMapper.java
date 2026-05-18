package org.phoebus.channelfinder.configuration;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.core.user.OAuth2UserAuthority;

/**
 * Maps the authorities produced by {@code oauth2Login()} into the same {@code ROLE_<UPPER>}
 * authorities that the JWT authentication converter produces for bearer-token requests.
 *
 * <p>The default Spring mapper only exposes scope-derived authorities ({@code SCOPE_*}) which are
 * not useful for the existing role-based authorization logic in {@code AuthorizationService}. This
 * mapper reads a configurable claim (default {@code roles}) from the id-token or userinfo response
 * and emits {@code ROLE_<UPPER>} authorities so that an OIDC-login user and a bearer-token user
 * with the same claim values are authorized identically.
 */
public class OidcUserAuthoritiesMapper implements GrantedAuthoritiesMapper {

  private final String rolesClaim;

  public OidcUserAuthoritiesMapper(String rolesClaim) {
    this.rolesClaim = Objects.requireNonNull(rolesClaim);
  }

  @Override
  public Collection<? extends GrantedAuthority> mapAuthorities(
      Collection<? extends GrantedAuthority> authorities) {
    List<GrantedAuthority> mapped = new ArrayList<>(authorities);
    for (GrantedAuthority authority : authorities) {
      Map<String, Object> claims = claimsFrom(authority);
      if (claims != null) {
        addRoleAuthorities(mapped, claims);
      }
    }
    return mapped;
  }

  private static Map<String, Object> claimsFrom(GrantedAuthority authority) {
    if (authority instanceof OidcUserAuthority oidc) {
      Map<String, Object> idTokenClaims =
          oidc.getIdToken() != null ? oidc.getIdToken().getClaims() : null;
      if (idTokenClaims != null && !idTokenClaims.isEmpty()) {
        return idTokenClaims;
      }
      return oidc.getUserInfo() != null ? oidc.getUserInfo().getClaims() : null;
    }
    if (authority instanceof OAuth2UserAuthority oauth2) {
      return oauth2.getAttributes();
    }
    return null;
  }

  private void addRoleAuthorities(List<GrantedAuthority> out, Map<String, Object> claims) {
    Object value = claims.get(rolesClaim);
    if (value == null) {
      return;
    }
    if (value instanceof String s) {
      if (!s.isBlank()) {
        out.add(toAuthority(s));
      }
      return;
    }
    if (value instanceof Collection<?> c) {
      for (Object o : c) {
        if (o == null) {
          continue;
        }
        String s = o.toString();
        if (!s.isBlank()) {
          out.add(toAuthority(s));
        }
      }
      return;
    }
    out.add(toAuthority(value.toString()));
  }

  private static GrantedAuthority toAuthority(String value) {
    return new SimpleGrantedAuthority("ROLE_" + value.toUpperCase(Locale.ROOT));
  }
}
