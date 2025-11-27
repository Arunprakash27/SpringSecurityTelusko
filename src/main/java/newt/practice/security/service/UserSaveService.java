package newt.practice.security.service;

import newt.practice.security.entity.Users;
import newt.practice.security.repository.UserRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserSaveService {
    private final UserRepository userRepository;
    private BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder(12);

    public UserSaveService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public Users saveUser(Users users){
        return userRepository.save(new Users(users.getUsername(),passwordEncoder.encode(users.getPassword())));
    }
}