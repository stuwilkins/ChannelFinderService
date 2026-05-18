package org.phoebus.channelfinder.configuration;

import static org.springframework.security.config.Customizer.withDefaults;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.apache.commons.lang3.ArrayUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.authentication.BindAuthenticator;
import org.springframework.security.ldap.authentication.LdapAuthenticationProvider;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Single {@link SecurityFilterChain} that supports HTTP Basic (LDAP / embedded LDAP / demo auth),
 * optional JWT bearer-token validation for the REST API, and optional OIDC authorization-code login
 * for the bundled static admin UI.
 *
 * <p>All OAuth2 / OIDC features are opt-in:
 *
 * <ul>
 *   <li>{@code oauth2.resourceserver.enabled=true} enables JWT validation. The token's authorities
 *       are read from a configurable claim ({@code
 *       spring.security.oauth2.resourceserver.jwt.authorities-claim-name}, default {@code roles}),
 *       upper-cased and prefixed with {@code ROLE_} so they line up with the existing {@code
 *       admin-groups}/{@code channel-groups}/etc. mapping consumed by {@code AuthorizationService}.
 *   <li>{@code oauth2.login.enabled=true} enables the OIDC code flow for the static UI. Once the
 *       user has a session, the bundled UI's JavaScript can call the REST API using its session
 *       cookie ({@code credentials: 'same-origin'}) &mdash; no token-bridge endpoint required.
 * </ul>
 *
 * <p>The legacy {@code security.permit-anonymous-get=true} behaviour is preserved by a {@link
 * #ignoringCustomizer() WebSecurityCustomizer} that skips the entire chain for {@code GET}
 * requests. Operators who want every read to require authentication should flip the property to
 * {@code false}.
 */
@Configuration
public class WebSecurityConfig {

  @Value("${cors.allowed-origins:*}")
  private List<String> corsAllowedOrigins;

  @Value("${oauth2.resourceserver.enabled:false}")
  private boolean oauthResourceServerEnabled;

  @Value("${oauth2.login.enabled:false}")
  private boolean oauthLoginEnabled;

  @Value("${oauth2.resourceserver.required-audience:}")
  private String requiredAudience;

  @Value("${oauth2.oidc.roles-claim:roles}")
  private String oidcRolesClaim;

  @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri:}")
  private String jwtIssuerUri;

  @Value("${spring.security.oauth2.resourceserver.jwt.jwk-set-uri:}")
  private String jwtJwkSetUri;

  @Value("${spring.security.oauth2.resourceserver.jwt.authorities-claim-name:roles}")
  private String jwtAuthoritiesClaimName;

  @Value("${spring.security.oauth2.resourceserver.jwt.authority-prefix:ROLE_}")
  private String jwtAuthorityPrefix;

  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    // CSRF disabled: the REST API surface is stateless (Basic / Bearer). The OIDC login flow
    // adds a browser session, but the only state-changing endpoints exposed to the browser
    // session are the API itself — those still rely on the same cookie + same-origin policy
    // the browser enforces. If state-changing /ui/** endpoints are ever added, re-enable CSRF
    // selectively for those paths.
    http.csrf(csrf -> csrf.disable())
        .cors(cors -> cors.configurationSource(corsConfigurationSource()))
        .sessionManagement(
            s ->
                s.sessionCreationPolicy(
                    oauthLoginEnabled
                        ? SessionCreationPolicy.IF_REQUIRED
                        : SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
        .httpBasic(withDefaults());

    if (oauthResourceServerEnabled) {
      http.oauth2ResourceServer(
          o ->
              o.jwt(
                  jwt ->
                      jwt.decoder(jwtDecoder())
                          .jwtAuthenticationConverter(jwtAuthenticationConverter())));
    }

    if (oauthLoginEnabled) {
      http.oauth2Login(
          login ->
              login
                  .userInfoEndpoint(
                      u -> u.userAuthoritiesMapper(new OidcUserAuthoritiesMapper(oidcRolesClaim)))
                  .defaultSuccessUrl("/", true));
      http.logout(
          l -> l.logoutSuccessUrl("/").invalidateHttpSession(true).deleteCookies("JSESSIONID"));
    }

    return http.build();
  }

  @Bean
  public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
    config.setAllowedOriginPatterns(corsAllowedOrigins);
    config.setAllowedMethods(
        List.of(
            HttpMethod.GET.name(),
            HttpMethod.POST.name(),
            HttpMethod.PUT.name(),
            HttpMethod.DELETE.name(),
            HttpMethod.PATCH.name(),
            HttpMethod.OPTIONS.name()));
    config.setAllowedHeaders(List.of("*"));
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/**", config);
    return source;
  }

  /**
   * Preserves the historical "GETs are anonymous" behaviour. Set {@code
   * security.permit-anonymous-get=false} to route every request, including reads, through the
   * filter chain.
   */
  @Bean
  @ConditionalOnProperty(
      name = "security.permit-anonymous-get",
      havingValue = "true",
      matchIfMissing = true)
  public WebSecurityCustomizer ignoringCustomizer() {
    return web -> web.ignoring().requestMatchers(HttpMethod.GET, "/**");
  }

  /**
   * {@link JwtDecoder} configured from either the issuer-uri (preferred) or an explicit
   * jwk-set-uri, with an optional audience validator layered onto Spring's defaults. Only created
   * when {@code oauth2.resourceserver.enabled=true} so installing the starter has no behavioural
   * impact unless the feature is explicitly switched on.
   */
  @Bean
  @ConditionalOnProperty(name = "oauth2.resourceserver.enabled", havingValue = "true")
  public JwtDecoder jwtDecoder() {
    NimbusJwtDecoder decoder;
    if (jwtJwkSetUri != null && !jwtJwkSetUri.isBlank()) {
      decoder = NimbusJwtDecoder.withJwkSetUri(jwtJwkSetUri).build();
    } else if (jwtIssuerUri != null && !jwtIssuerUri.isBlank()) {
      decoder = (NimbusJwtDecoder) JwtDecoders.fromIssuerLocation(jwtIssuerUri);
    } else {
      throw new IllegalStateException(
          "oauth2.resourceserver.enabled=true requires either"
              + " spring.security.oauth2.resourceserver.jwt.issuer-uri or"
              + " spring.security.oauth2.resourceserver.jwt.jwk-set-uri to be set");
    }
    List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
    validators.add(
        (jwtIssuerUri == null || jwtIssuerUri.isBlank())
            ? JwtValidators.createDefault()
            : JwtValidators.createDefaultWithIssuer(jwtIssuerUri));
    if (requiredAudience != null && !requiredAudience.isBlank()) {
      validators.add(audienceValidator(requiredAudience));
    }
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(validators));
    return decoder;
  }

  private static OAuth2TokenValidator<Jwt> audienceValidator(String required) {
    return token -> {
      List<String> audiences = token.getAudience();
      if (audiences != null && audiences.contains(required)) {
        return OAuth2TokenValidatorResult.success();
      }
      return OAuth2TokenValidatorResult.failure(
          new OAuth2Error(
              "invalid_token",
              "Required audience '" + required + "' missing from JWT aud claim",
              null));
    };
  }

  /**
   * JWT → {@link AbstractAuthenticationToken} converter that reads authorities from the configured
   * claim, upper-cases each value (so {@code cf-admins} becomes {@code ROLE_CF-ADMINS}) and applies
   * the configured prefix.
   */
  private Converter<Jwt, AbstractAuthenticationToken> jwtAuthenticationConverter() {
    JwtAuthenticationConverter outer = new JwtAuthenticationConverter();
    outer.setJwtGrantedAuthoritiesConverter(
        uppercasingAuthoritiesConverter(jwtAuthoritiesClaimName, jwtAuthorityPrefix));
    return outer;
  }

  /**
   * Builds a JWT → authorities converter that reads {@code claimName}, upper-cases each value and
   * prefixes with {@code prefix}. Exposed for direct unit testing.
   */
  static Converter<Jwt, java.util.Collection<GrantedAuthority>> uppercasingAuthoritiesConverter(
      String claimName, String prefix) {
    JwtGrantedAuthoritiesConverter raw = new JwtGrantedAuthoritiesConverter();
    raw.setAuthoritiesClaimName(claimName);
    raw.setAuthorityPrefix(""); // we add our own prefix after upper-casing
    return jwt -> {
      var in = raw.convert(jwt);
      if (in == null) {
        return List.of();
      }
      List<GrantedAuthority> out = new ArrayList<>(in.size());
      for (GrantedAuthority a : in) {
        String v = a.getAuthority();
        if (v == null || v.isBlank()) {
          continue;
        }
        out.add(new SimpleGrantedAuthority(prefix + v.toUpperCase(Locale.ROOT)));
      }
      return out;
    };
  }

  /** External LDAP configuration properties */
  @Value("${ldap.enabled:false}")
  boolean ldap_enabled;

  @Value("${ldap.urls:ldaps://localhost:389/}")
  String ldap_url;

  @Value("${ldap.user.dn.pattern}")
  String ldap_user_dn_pattern;

  @Value("${ldap.groups.search.base}")
  String ldap_groups_search_base;

  @Value("${ldap.groups.search.pattern}")
  String ldap_groups_search_pattern;

  /** Embedded LDAP configuration properties */
  @Value("${embedded_ldap.enabled:false}")
  boolean embedded_ldap_enabled;

  @Value("${embedded_ldap.urls:ldaps://localhost:389/}")
  String embedded_ldap_url;

  @Value("${embedded_ldap.user.dn.pattern}")
  String embedded_ldap_user_dn_pattern;

  @Value("${embedded_ldap.groups.search.base}")
  String embedded_ldap_groups_search_base;

  @Value("${embedded_ldap.groups.search.pattern}")
  String embedded_ldap_groups_search_pattern;

  /** Demo authorization based on in memory user credentials */
  @Value("${demo_auth.enabled:false}")
  boolean demo_auth_enabled;

  @Value("${demo_auth.delimiter.roles::}")
  String demo_auth_delimiter_roles;

  @Value("${demo_auth.users}")
  String[] demo_auth_users;

  @Value("${demo_auth.pwds}")
  String[] demo_auth_pwds;

  @Value("${demo_auth.roles}")
  String[] demo_auth_roles;

  /** File based authentication */
  @Value("${file.auth.enabled:true}")
  boolean file_enabled;

  @Bean
  public AuthenticationManager authenticationManager(List<AuthenticationProvider> providers) {
    return new ProviderManager(providers);
  }

  @Bean
  @ConditionalOnProperty(name = "ldap.enabled", havingValue = "true")
  public AuthenticationProvider ldapAuthProvider() {

    DefaultSpringSecurityContextSource contextSource =
        new DefaultSpringSecurityContextSource(ldap_url);
    contextSource.afterPropertiesSet();

    DefaultLdapAuthoritiesPopulator authPopulator =
        new DefaultLdapAuthoritiesPopulator(contextSource, ldap_groups_search_base);
    authPopulator.setGroupSearchFilter(ldap_groups_search_pattern);
    authPopulator.setSearchSubtree(true);
    authPopulator.setIgnorePartialResultException(true);

    BindAuthenticator bindAuthenticator = new BindAuthenticator(contextSource);
    bindAuthenticator.setUserDnPatterns(new String[] {ldap_user_dn_pattern});

    return new LdapAuthenticationProvider(bindAuthenticator, authPopulator);
  }

  @Bean
  @ConditionalOnProperty(name = "embedded_ldap.enabled", havingValue = "true")
  public AuthenticationProvider embeddedLdapAuthProvider() {

    DefaultSpringSecurityContextSource contextSource =
        new DefaultSpringSecurityContextSource(embedded_ldap_url);
    contextSource.afterPropertiesSet();

    DefaultLdapAuthoritiesPopulator authPopulator =
        new DefaultLdapAuthoritiesPopulator(contextSource, embedded_ldap_groups_search_base);
    authPopulator.setGroupSearchFilter(embedded_ldap_groups_search_pattern);
    authPopulator.setSearchSubtree(true);
    authPopulator.setIgnorePartialResultException(true);

    BindAuthenticator bindAuthenticator = new BindAuthenticator(contextSource);
    bindAuthenticator.setUserDnPatterns(new String[] {embedded_ldap_user_dn_pattern});

    return new LdapAuthenticationProvider(bindAuthenticator, authPopulator);
  }

  @Bean
  @Conditional(DemoAuthCondition.class)
  public AuthenticationProvider demoAuthProvider() {

    InMemoryUserDetailsManager manager = new InMemoryUserDetailsManager();
    PasswordEncoder encoder = encoder();

    for (int i = 0; i < demo_auth_users.length; i++) {
      String[] userroles = demo_auth_roles[i].split(demo_auth_delimiter_roles);

      manager.createUser(
          User.withUsername(demo_auth_users[i])
              .password(encoder.encode(demo_auth_pwds[i]))
              .roles(userroles)
              .build());
    }

    DaoAuthenticationProvider provider = new DaoAuthenticationProvider(manager);
    provider.setPasswordEncoder(encoder);
    return provider;
  }

  @Bean
  public PasswordEncoder encoder() {
    return new BCryptPasswordEncoder();
  }

  private static class DemoAuthCondition implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {

      Environment environment = context.getEnvironment();

      Boolean isDemoAuthEnabled =
          environment.getProperty("demo_auth.enabled", Boolean.class, false);
      String[] demoAuthPwds = environment.getProperty("demo_auth.pwds", String[].class);
      String[] demoAuthRoles = environment.getProperty("demo_auth.roles", String[].class);
      String[] demoAuthUsers = environment.getProperty("demo_auth.users", String[].class);

      return isDemoAuthEnabled
          && !ArrayUtils.isEmpty(demoAuthUsers)
          && !ArrayUtils.isEmpty(demoAuthPwds)
          && !ArrayUtils.isEmpty(demoAuthRoles)
          && demoAuthUsers.length == demoAuthPwds.length
          && demoAuthPwds.length == demoAuthRoles.length;
    }
  }
}
