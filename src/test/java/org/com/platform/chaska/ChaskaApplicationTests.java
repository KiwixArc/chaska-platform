package org.com.platform.chaska;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
@DisplayName("Ch'asca Modular Monolith Application Context Bootstrap Test")
class ChaskaApplicationTests {

    @Test
    @DisplayName("Should bootstrap the Spring Boot application context cleanly with all Bounded Contexts wired")
    void contextLoads() {
    }
}
