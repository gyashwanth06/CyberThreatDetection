package com.cyberthreat.config;

import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.User;
import com.cyberthreat.service.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * First-start setup: creates the admin account, writes the sample datasets to ./sample-data,
 * trains the default ANN model and loads a demo analysis so the dashboard is populated.
 */
@Component
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserService users;
    private final ModelService models;
    private final SampleDataService samples;
    private final LogParser parser;
    private final LogFileService logFiles;
    private final DetectionService detection;

    @Value("${app.admin.username}")
    private String adminUser;
    @Value("${app.admin.password}")
    private String adminPassword;

    public DataInitializer(UserService users, ModelService models, SampleDataService samples, LogParser parser,
                           LogFileService logFiles, DetectionService detection) {
        this.users = users;
        this.models = models;
        this.samples = samples;
        this.parser = parser;
        this.logFiles = logFiles;
        this.detection = detection;
    }

    @Override
    public void run(String... args) throws Exception {
        Path dir = Paths.get("sample-data");
        Files.createDirectories(dir);
        for (SampleDataService.Sample s : SampleDataService.SAMPLES.values()) {
            Path p = dir.resolve(s.fileName());
            if (!Files.exists(p)) Files.write(p, samples.content(s));
        }

        boolean firstStart = !users.exists(adminUser);
        if (firstStart) {
            users.register(adminUser, "System Administrator", "admin@cyberthreat.local", adminPassword, "ADMIN");
            log.info("Created default admin account: {} / {}", adminUser, adminPassword);
        }

        if (models.activeModel().isEmpty()) {
            log.info("No trained model found - training default ANN on the built-in dataset...");
            byte[] data = samples.content("training_dataset.csv");
            var parsed = parser.parse(new ByteArrayInputStream(data), "training_dataset.csv", 100000);
            models.train(parsed.records, "Built-in dataset (training_dataset.csv)",
                    ModelService.TrainingOptions.defaults(), "system");
        }

        if (firstStart) { // demo data for the admin account
            User admin = users.find(adminUser);
            logFiles.store("training_dataset.csv", samples.content("training_dataset.csv"), admin);
            LogFile demo = logFiles.store("sample_network_logs.csv",
                    samples.content("sample_network_logs.csv"), admin).file();
            detection.analyze(demo.getId(), admin);
        }
        log.info("Cyber Threat Detection is ready at http://localhost:8080  (login: {} / {})", adminUser, adminPassword);
    }
}
