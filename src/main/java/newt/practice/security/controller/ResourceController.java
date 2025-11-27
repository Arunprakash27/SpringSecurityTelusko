package newt.practice.security.controller;

import newt.practice.security.entity.Users;
import newt.practice.security.service.JwtService;
import newt.practice.security.service.UserSaveService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class ResourceController {

    private final UserSaveService userSaveService;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    public ResourceController(UserSaveService userSaveService, AuthenticationManager authenticationManager, JwtService jwtService) {
        this.userSaveService = userSaveService;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
    }

    @GetMapping("/fir")
    public ResponseEntity<String> getResource(){
        return ResponseEntity.ok("CONGRATS YOUR RESOURCE IS READY!");
    }

    @PostMapping("/register")
    public Users postResource(@RequestBody Users user){
        return userSaveService.saveUser(user);
    }

    @PostMapping("/login")
    public String loginMethod(@RequestBody Users users){
        System.out.println("Login methof Invoked");
        Authentication authentication = authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(users.getUsername(),users.getPassword()));
        return (authentication.isAuthenticated())? jwtService.generateToken(users.getUsername()): "FAILED";
    }
}
