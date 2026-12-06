package com.cyberthreat.controller;

import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.LogRecord;
import com.cyberthreat.entity.TrainedModel;
import com.cyberthreat.entity.User;
import com.cyberthreat.repository.TrainedModelRepository;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.*;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.Principal;
import java.util.List;

/** Module 3 - ANN model training and evaluation screens. */
@Controller
@RequestMapping("/model")
public class ModelController {

    private final UserRepository users;
    private final ModelService models;
    private final TrainedModelRepository modelRepo;
    private final LogFileService logFiles;
    private final SampleDataService samples;
    private final LogParser parser;

    public ModelController(UserRepository users, ModelService models, TrainedModelRepository modelRepo,
                           LogFileService logFiles, SampleDataService samples, LogParser parser) {
        this.users = users;
        this.models = models;
        this.modelRepo = modelRepo;
        this.logFiles = logFiles;
        this.samples = samples;
        this.parser = parser;
    }

    @GetMapping
    public String index(Model model, Principal p) {
        User me = GlobalControllerAdvice.current(users, p);
        model.addAttribute("models", modelRepo.findAllByOrderByCreatedAtDesc());
        model.addAttribute("labeledFiles", logFiles.labeledFiles(me));
        model.addAttribute("defaults", ModelService.TrainingOptions.defaults());
        return "model/index";
    }

    @PostMapping("/train")
    public String train(@RequestParam(defaultValue = "builtin") String source,
                        @RequestParam(required = false) Long fileId,
                        @RequestParam(defaultValue = "6000") int samplesCount,
                        @RequestParam(defaultValue = "64") int hidden1,
                        @RequestParam(defaultValue = "32") int hidden2,
                        @RequestParam(defaultValue = "40") int epochs,
                        @RequestParam(defaultValue = "0.003") double learningRate,
                        @RequestParam(defaultValue = "32") int batchSize,
                        @RequestParam(defaultValue = "20") int testPercent,
                        Principal p, RedirectAttributes ra) throws IOException {
        User me = GlobalControllerAdvice.current(users, p);
        if (hidden1 < 4 || hidden1 > 256 || hidden2 < 2 || hidden2 > 256)
            throw new IllegalArgumentException("Hidden layer sizes must be between 4 and 256");
        if (epochs < 1 || epochs > 300) throw new IllegalArgumentException("Epochs must be between 1 and 300");
        if (learningRate <= 0 || learningRate > 0.5) throw new IllegalArgumentException("Learning rate must be in (0, 0.5]");
        if (testPercent < 10 || testPercent > 50) throw new IllegalArgumentException("Test split must be 10-50%");
        if (batchSize < 1 || batchSize > 1024) throw new IllegalArgumentException("Batch size must be 1-1024");

        List<LogRecord> records;
        String datasetName;
        if ("file".equals(source)) {
            if (fileId == null) throw new IllegalArgumentException("Please select a labelled log file");
            LogFile f = logFiles.get(fileId, me);
            records = logFiles.allRecords(f);
            datasetName = f.getOriginalName();
        } else {
            int n = Math.max(500, Math.min(30000, samplesCount));
            records = parser.parse(new ByteArrayInputStream(samples.trainingData(n, System.nanoTime() % 100000)),
                    "builtin.csv", 100000).records;
            datasetName = "Built-in synthetic dataset (" + n + " events)";
        }
        TrainedModel m = models.train(records, datasetName, new ModelService.TrainingOptions(hidden1, hidden2, epochs,
                learningRate, batchSize, testPercent / 100.0), me.getUsername());
        ra.addFlashAttribute("success", String.format("Model %s trained in %.1f s - test accuracy %.2f%%",
                m.getName(), m.getTrainingMillis() / 1000.0, m.getAccuracy() * 100));
        return "redirect:/model/" + m.getId();
    }

    @GetMapping("/{id}")
    public String view(@PathVariable Long id, Model model) {
        TrainedModel m = modelRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("Model not found"));
        model.addAttribute("m", m);
        model.addAttribute("report", models.report(m));
        model.addAttribute("classNames", com.cyberthreat.ml.ThreatClass.labels());
        return "model/view";
    }

    @PostMapping("/{id}/activate")
    @Transactional
    public String activate(@PathVariable Long id, RedirectAttributes ra) {
        TrainedModel target = modelRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("Model not found"));
        modelRepo.findAll().forEach(m -> m.setActive(m.getId().equals(target.getId())));
        ra.addFlashAttribute("success", target.getName() + " is now the active detection model");
        return "redirect:/model";
    }

    @PostMapping("/{id}/delete")
    public String delete(@PathVariable Long id, RedirectAttributes ra) {
        TrainedModel m = modelRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("Model not found"));
        if (m.isActive()) throw new IllegalArgumentException("The active model cannot be deleted");
        modelRepo.delete(m);
        ra.addFlashAttribute("success", m.getName() + " deleted");
        return "redirect:/model";
    }
}
