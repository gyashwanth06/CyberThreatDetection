package com.cyberthreat.service;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Deterministic sample datasets that can be downloaded from the UI and are used for the default model. */
@Service
public class SampleDataService {

    public record Sample(String fileName, String description, int rows, long seed, boolean labeled, int invalid,
                         String delimiter) {
    }

    public static final Map<String, Sample> SAMPLES = new LinkedHashMap<>();

    static {
        add(new Sample("training_dataset.csv", "Labelled dataset (6,000 events) used to train the ANN", 6000, 7, true, 0, ","));
        add(new Sample("sample_network_logs.csv", "Unlabelled network log (~500 events incl. 20 invalid rows) for detection",
                480, 21, false, 20, ","));
        add(new Sample("labelled_test_logs.csv", "Labelled test log (1,500 events) - shows accuracy against ground truth",
                1500, 99, true, 0, ","));
        add(new Sample("security_events.txt", "Tab-separated .txt security log (800 events)", 800, 55, false, 5, "\t"));
    }

    private static void add(Sample s) {
        SAMPLES.put(s.fileName(), s);
    }

    private final DatasetGenerator generator;

    public SampleDataService(DatasetGenerator generator) {
        this.generator = generator;
    }

    public byte[] content(String name) {
        Sample s = SAMPLES.get(name);
        if (s == null) throw new IllegalArgumentException("Unknown sample " + name);
        return content(s);
    }

    public byte[] content(Sample s) {
        List<String> lines = generator.generate(s.rows(), s.seed(), s.labeled(), s.invalid(), "2026-10-03");
        StringBuilder sb = new StringBuilder();
        for (String l : lines) sb.append(s.delimiter().equals(",") ? l : l.replace(",", s.delimiter())).append('\n');
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** Fresh labelled dataset for the "built-in dataset" training option. */
    public byte[] trainingData(int rows, long seed) {
        return String.join("\n", generator.generate(rows, seed, true, 0, "2026-10-03")).getBytes(StandardCharsets.UTF_8);
    }
}
