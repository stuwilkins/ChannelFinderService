package org.phoebus.channelfinder.web.v0.controller;

import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Lightweight identity probe used by the bundled static admin UI to render its "Signed in / Sign
 * in" indicator. Returns 200 with {@code {name, authorities[]}} when the request carries an
 * authenticated session (or bearer token), 401 otherwise.
 *
 * <p>Only registered when {@code oauth2.login.enabled=true}; the static UI treats a 404 as "this
 * deployment doesn't support OIDC login" and hides its auth pane.
 *
 * <p>Unlike a token-issuing endpoint, this controller never hands out a credential, so no
 * cross-origin or CSRF protection beyond Spring Security's defaults is required.
 */
@RestController
@ConditionalOnProperty(name = "oauth2.login.enabled", havingValue = "true")
public class UiMeController {

  @GetMapping("/ui/me")
  public ResponseEntity<Map<String, Object>> me(Authentication authentication) {
    if (authentication == null
        || !authentication.isAuthenticated()
        || authentication instanceof AnonymousAuthenticationToken) {
      return ResponseEntity.status(401).build();
    }
    List<String> authorities =
        authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();
    return ResponseEntity.ok(Map.of("name", authentication.getName(), "authorities", authorities));
  }
}
