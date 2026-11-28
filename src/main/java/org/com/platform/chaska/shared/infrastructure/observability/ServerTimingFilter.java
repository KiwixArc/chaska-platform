package org.com.platform.chaska.shared.infrastructure.observability;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Initializes and clears {@link ServerTimingContext} per HTTP request and attaches
 * a {@code Server-Timing} header whenever the response has not yet been committed.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class ServerTimingFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        ServerTimingContext.start();
        long reqStartNs = System.nanoTime();
        try {
            filterChain.doFilter(request, response);
        } finally {
            try {
                if (!response.isCommitted()) {
                    double totalMs = (System.nanoTime() - reqStartNs) / 1_000_000.0;
                    ServerTimingContext.recordMs("srv_total", totalMs);
                    String header = ServerTimingContext.formatHeaderValue();
                    if (!header.isEmpty() && !response.containsHeader("Server-Timing")) {
                        response.setHeader("Server-Timing", header);
                    }
                }
            } finally {
                ServerTimingContext.clear();
            }
        }
    }
}
