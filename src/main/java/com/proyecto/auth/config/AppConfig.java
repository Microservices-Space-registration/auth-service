package com.proyecto.auth.config;

import com.proyecto.auth.service.JwtIssuer;
import java.security.PrivateKey;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class AppConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    PrivateKey jwtPrivateKey(JwtProperties props) {
        return PemKeys.readPrivateKey(props.privateKeyFile());
    }

    @Bean
    JwtIssuer jwtIssuer(PrivateKey jwtPrivateKey, Clock clock, JwtProperties props) {
        return new JwtIssuer(jwtPrivateKey, clock, props.accessTtl());
    }
}
