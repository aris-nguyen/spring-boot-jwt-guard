package com.example.jwtguard.user;

import com.example.jwtguard.security.UserPrincipal;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {

    /** principal is the object JwtAuthenticationFilter put into the SecurityContext. */
    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal UserPrincipal principal) {
        return new MeResponse(principal.getId(), principal.getUsername(), principal.getRole());
    }
}
