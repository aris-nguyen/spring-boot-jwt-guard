package com.example.jwtguard;

import java.time.Duration;
import java.util.Base64;

import com.example.jwtguard.security.JwtProperties;
import com.example.jwtguard.security.JwtService;
import com.example.jwtguard.user.Role;
import com.example.jwtguard.user.User;
import com.example.jwtguard.user.UserRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Sends requests through the real filter chain, with no security mocking. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthFlowTest {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired JwtProperties jwtProperties;

    @BeforeEach
    void createUser() {
        users.deleteAll();
        users.save(new User("binh", passwordEncoder.encode("matkhau1"), Role.USER));
    }

    @Test
    void loginThenMeReturnsCurrentUserOnly() throws Exception {
        login("binh", "matkhau1")
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900));

        Long id = users.findByUsername("binh").orElseThrow().getId();
        me(tokenOfBinh())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$.id").value(id))
                .andExpect(jsonPath("$.username").value("binh"))
                .andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void wrongPasswordAndUnknownUserLookTheSame() throws Exception {
        String wrongPassword = body(login("binh", "sai").andExpect(status().isUnauthorized()));
        String unknownUser = body(login("khongco", "matkhau1").andExpect(status().isUnauthorized()));

        assertThat(wrongPassword).contains("Invalid username or password").isEqualTo(unknownUser);
    }

    @Test
    void blankFieldReturns400() throws Exception {
        login("binh", "")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.password").value("must not be blank"));
    }

    @Test
    void meWithoutTokenReturns401Json() throws Exception {
        mvc.perform(get("/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void tamperedPayloadIsRejected() throws Exception {
        users.save(new User("admin", passwordEncoder.encode("matkhau2"), Role.ADMIN));
        String[] parts = tokenOfBinh().split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1])).replace("binh", "admin");
        String forged = parts[0] + "."
                + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes()) + "." + parts[2];

        me(forged).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() throws Exception {
        String otherSecret = Base64.getEncoder().encodeToString("mot-khoa-khac-dai-hon-32-byte-nhe!!!".getBytes());
        var attacker = new JwtService(new JwtProperties(otherSecret, Duration.ofMinutes(15)));

        me(attacker.createToken("binh")).andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        var past = new JwtService(new JwtProperties(jwtProperties.secret(), Duration.ofMinutes(-1)));

        me(past.createToken("binh")).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenOfDeletedUserIsRejected() throws Exception {
        String token = tokenOfBinh();
        me(token).andExpect(status().isOk());

        users.deleteAll();

        me(token).andExpect(status().isUnauthorized());
    }

    @Test
    void loginStillWorksWithBrokenTokenInHeader() throws Exception {
        mvc.perform(post("/login").header("Authorization", "Bearer hong")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"binh\",\"password\":\"matkhau1\"}"))
                .andExpect(status().isOk());
    }

    private ResultActions login(String username, String password) throws Exception {
        return mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"%s\",\"password\":\"%s\"}".formatted(username, password)));
    }

    private ResultActions me(String token) throws Exception {
        return mvc.perform(get("/me").header("Authorization", "Bearer " + token));
    }

    private String tokenOfBinh() throws Exception {
        return JsonPath.read(body(login("binh", "matkhau1").andExpect(status().isOk())), "$.accessToken");
    }

    private static String body(ResultActions result) throws Exception {
        return result.andReturn().getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8);
    }
}
