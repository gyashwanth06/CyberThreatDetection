package com.cyberthreat;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Cyber Threat Detection Based On Artificial Neural Networks Using Event Profiles.
 *
 * <pre>
 * Raw Logs -> Event Profiling -> Preprocessing -> ANN -> Bayesian Inference -> Threat Score -> Alert
 * </pre>
 */
@SpringBootApplication
public class CyberThreatApplication {

    public static void main(String[] args) {
        SpringApplication.run(CyberThreatApplication.class, args);
    }
}
