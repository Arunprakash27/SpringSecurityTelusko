package newt.practice.security.service;

import newt.practice.security.entity.UserPrincipal;
import newt.practice.security.entity.Users;
import newt.practice.security.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class MyUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public MyUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Users user= userRepository.findByUsername(username);
        if(user==null){
            System.out.println("No user found 404 Error");
            throw new RuntimeException("USER NOT FOUND");
        }
        return new UserPrincipal(user);
    }
}
