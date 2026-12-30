# Spring Boot JWT Guard

Learn Spring Security and JWT through 2 endpoints.

| Endpoint | Who can call it | Result |
|---|---|---|
| `POST /login` | Anyone | Exchanges a username and password for an access token |
| `GET /me` | Holders of a valid token | Information about the current user |

Stack: Java 21, Spring Boot 4.2, Spring Security 7, JPA, SQLite, jjwt.

## 1. Run it

```bash
mvn spring-boot:run
```

The app creates `spring-boot-jwt-guard.db` and a sample user `an` / `password123`. Open another terminal to call the API.

Log in and save the token to a variable (requires `jq`):

```bash
TOKEN=$(curl -s -X POST localhost:8080/login -H 'Content-Type: application/json' -d '{"username":"an","password":"password123"}' | jq -r .accessToken)
```

Call `/me` with the token:

```bash
curl -i localhost:8080/me -H "Authorization: Bearer $TOKEN"
```

The response is `{"id":1,"username":"an","role":"USER"}`. Without a token you get 401:

```bash
curl -i localhost:8080/me
```

Run the tests:

```bash
mvn verify
```

## 2. Two concepts to keep apart

- **Authentication**: who are you? Failure returns **401**.
- **Authorization**: are you allowed to do this? Failure returns **403**.

Spring Security is a chain of filters in front of your controllers. A request must pass the whole chain before it reaches your code.

## 3. What is a JWT?

A JWT is a string with 3 parts separated by dots: `header.payload.signature`.

| Part | Content in this project |
|---|---|
| Header | `{"alg":"HS256"}` |
| Payload | `{"sub":"an","iat":...,"exp":...}`: who it belongs to, when it was issued, when it expires |
| Signature | Computed from the header, the payload and the server's secret key |

Two common misunderstandings:

- **The payload is not encrypted.** It is only Base64URL, so anyone holding the token can read it. Never put a password in it.
- **The signature prevents tampering, not reading.** Change `an` to `admin` and the signature no longer matches, so the server rejects the token. The test `tamperedPayloadIsRejected` does exactly this.

Anyone with the secret key can create a token for any user, so keep the key private.

## 4. The `POST /login` flow

```mermaid
sequenceDiagram
    participant C as Client
    participant A as AuthController
    participant M as AuthenticationManager
    participant U as AppUserDetailsService
    participant J as JwtService
    C->>A: username, password
    A->>M: authenticate(...)
    M->>U: loadUserByUsername
    U-->>M: UserPrincipal (with password hash)
    M->>M: BCrypt compares password with hash
    alt Wrong
        M-->>A: BadCredentialsException
        A-->>C: 401 (via GlobalExceptionHandler)
    else Correct
        M-->>A: Authentication
        A->>J: createToken(username)
        A-->>C: 200 + accessToken
    end
```

You never compare passwords yourself. Spring's `DaoAuthenticationProvider` does it; you only supply how to find a user and how to hash passwords.

## 5. The `GET /me` flow

```mermaid
sequenceDiagram
    participant C as Client
    participant F as JwtAuthenticationFilter
    participant S as Authorization check
    participant U as UserController
    C->>F: Authorization: Bearer token
    F->>F: Verify signature and expiry
    F->>F: Load user from DB, put into SecurityContext
    F->>S: continue
    alt No user in SecurityContext
        S-->>C: 401 (via RestAuthenticationEntryPoint)
    else User present
        S->>U: @AuthenticationPrincipal
        U-->>C: 200 + id, username, role
    end
```

`SecurityContext` is where Spring Security keeps the current user of a request. The filter writes to it and the controller reads from it.

## 6. Suggested reading order

The files are in `src/main/java/com/example/jwtguard/`.

1. `security/SecurityConfig`: the big picture, which endpoints are open and which are locked.
2. `user/User` and `security/UserPrincipal`: your entity and how it is adapted to the type Spring Security understands.
3. `security/AppUserDetailsService`: how users are found.
4. `auth/AuthController`: login.
5. `security/JwtService`: creating and verifying tokens.
6. `security/JwtAuthenticationFilter`: the most important part, turning a token into the current user.
7. `user/UserController`: using the result of the filter.
8. `security/RestAuthenticationEntryPoint` and `common/GlobalExceptionHandler`: error responses.
9. `AuthFlowTest` (in `src/test`): attack and error scenarios.

## 7. Why it is built this way

- **CSRF is disabled.** CSRF relies on the browser sending cookies automatically. Here the token is in a header that the client adds itself. If you move the token into a cookie, enable CSRF again.
- **Stateless.** The server keeps no session. A token still works after a restart, as long as the key is unchanged and the token has not expired.
- **The user is loaded from the DB on every request.** Deleted users and role changes take effect immediately, at the cost of one extra query. The alternative is to store the role in the token: faster, but old permissions last until the token expires.
- **The filter never returns 401 itself.** A bad token only means "not logged in". Public endpoints such as `/login` still work, and protected endpoints are blocked later in the chain.
- **Errors are handled in two places.** `@RestControllerAdvice` only catches errors from Spring MVC. Filter errors happen earlier, so they need an `AuthenticationEntryPoint`.
- **Same message for a wrong username or password.** Attackers cannot discover which usernames exist.

## 8. Troubleshooting

| Symptom | Usual cause |
|---|---|
| `/me` always returns 401 | Missing `Bearer ` before the token, or the token is older than 15 minutes |
| An unknown URL returns 401 instead of 404 | By design: without login every URL except `/login` is blocked. With a token you get 404 |
| App fails to start with `WeakKeyException` | `JWT_SECRET` is shorter than 32 bytes after Base64 decoding |
| Old tokens stop working after changing `JWT_SECRET` | Expected, the old signatures do not match the new key |

## 9. Before using this in a real project

Generate your own key and set it in the `JWT_SECRET` environment variable instead of using the default in `application.yml`:

```bash
openssl rand -base64 32
```

This project does **not** include: registration, refresh tokens, logout or token revocation, role-based authorization, login rate limiting, HTTPS, or database migrations. Also delete `DataSeeder`, because it creates a user with a publicly known password.

## 10. Exercises

1. Set `app.jwt.expiration` to `10s`, log in, wait, then call `/me`.
2. Run `echo "$TOKEN" | cut -d. -f2 | base64 -d` to read the payload yourself.
3. Add `GET /admin` for `ADMIN` only with `.requestMatchers("/admin").hasRole("ADMIN")`. Call it as user `an` and observe the 403.
4. Write an `AccessDeniedHandler` so that 403 errors also return JSON.
5. Write `POST /register`, and remember to hash the password with `PasswordEncoder`.
