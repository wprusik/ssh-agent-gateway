package com.github.wprusik.sshagentgateway;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

final class LoginThrottle extends OncePerRequestFilter {
    private static final int MAX_FAILURES = 10;
    private static final long BLOCK_SECONDS = Duration.ofMinutes(10).toSeconds();
    private final GatewayStore store;
    private final Set<String> inProgress = ConcurrentHashMap.newKeySet();
    private final SavedRequestAwareAuthenticationSuccessHandler success = new SavedRequestAwareAuthenticationSuccessHandler();
    private final SimpleUrlAuthenticationFailureHandler failure = new SimpleUrlAuthenticationFailureHandler("/login?error");
    private final PathPatternRequestMatcher login = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, "/login");

    LoginThrottle(GatewayStore store) {
        this.store = store;
        success.setDefaultTargetUrl("/");
        success.setAlwaysUseDefaultTargetUrl(true);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !login.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String address = request.getRemoteAddr();
        if (!inProgress.add(address)) {
            reject(response, 1, "Trwa próba logowania z tego adresu IP.");
            return;
        }
        try {
            long secondsLeft = store.loginBlockUntil(address) - Instant.now().getEpochSecond();
            if (secondsLeft > 0) {
                blocked(response, secondsLeft);
                return;
            }
            chain.doFilter(request, response);
        } finally {
            inProgress.remove(address);
        }
    }

    void onSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException, ServletException {
        store.clearLoginFailures(request.getRemoteAddr());
        success.onAuthenticationSuccess(request, response, authentication);
    }

    void onFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException, ServletException {
        if (exception instanceof BadCredentialsException) {
            long now = Instant.now().getEpochSecond();
            long until = store.recordLoginFailure(request.getRemoteAddr(), now, MAX_FAILURES, now + BLOCK_SECONDS);
            if (until > now) {
                blocked(response, until - now);
                return;
            }
        }
        failure.onAuthenticationFailure(request, response, exception);
    }

    private static void blocked(HttpServletResponse response, long seconds) throws IOException {
        reject(response, seconds, "Za dużo błędnych prób logowania z tego adresu IP.");
    }

    private static void reject(HttpServletResponse response, long seconds, String reason) throws IOException {
        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(seconds));
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().println(reason + " Spróbuj ponownie za " + seconds + " s.");
    }
}
