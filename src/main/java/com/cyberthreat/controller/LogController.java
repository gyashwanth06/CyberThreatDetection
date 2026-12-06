package com.cyberthreat.controller;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.PreprocessResult;
import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.User;
import com.cyberthreat.ml.ThreatModel;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.*;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.IOException;
import java.security.Principal;
import java.util.ArrayList;
import java.util.List;

/** Module 1 (log upload / view / delete) and Module 2 (event profiling &amp; preprocessing) screens. */
@Controller
public class LogController {

    private final UserRepository users;
    private final LogFileService logFiles;
    private final EventProfileService profiler;
    private final ModelService models;
    private final SampleDataService samples;

    public LogController(UserRepository users, LogFileService logFiles, EventProfileService profiler,
                         ModelService models, SampleDataService samples) {
        this.users = users;
        this.logFiles = logFiles;
        this.profiler = profiler;
        this.models = models;
        this.samples = samples;
    }

    private User me(Principal p) {
        return GlobalControllerAdvice.current(users, p);
    }

    @GetMapping("/logs")
    public String list(Model model, Principal p) {
        model.addAttribute("files", logFiles.list(me(p)));
        return "logs/list";
    }

    @GetMapping("/logs/upload")
    public String uploadForm(Model model) {
        model.addAttribute("samples", SampleDataService.SAMPLES.values());
        return "logs/upload";
    }

    @PostMapping("/logs/upload")
    public String upload(@RequestParam("file") MultipartFile file, Principal p, RedirectAttributes ra) throws IOException {
        LogFileService.UploadSummary s = logFiles.upload(file, me(p));
        ra.addFlashAttribute("uploaded", s);
        return "redirect:/logs/" + s.file().getId();
    }

    @PostMapping("/logs/sample")
    public String useSample(@RequestParam String name, Principal p, RedirectAttributes ra) throws IOException {
        LogFileService.UploadSummary s = logFiles.store(name, samples.content(name), me(p));
        ra.addFlashAttribute("uploaded", s);
        return "redirect:/logs/" + s.file().getId();
    }

    @GetMapping("/logs/{id}")
    public String view(@PathVariable Long id, @RequestParam(defaultValue = "all") String filter,
                       @RequestParam(defaultValue = "0") int page, Model model, Principal p) {
        LogFile f = logFiles.get(id, me(p));
        model.addAttribute("file", f);
        model.addAttribute("filter", filter);
        model.addAttribute("page", logFiles.records(f, filter, page, 25));
        return "logs/view";
    }

    @PostMapping("/logs/{id}/delete")
    public String delete(@PathVariable Long id, Principal p, RedirectAttributes ra) throws IOException {
        LogFile f = logFiles.get(id, me(p));
        logFiles.delete(id, me(p));
        ra.addFlashAttribute("success", "Deleted '" + f.getOriginalName() + "' and its analysis results");
        return "redirect:/logs";
    }

    @GetMapping("/logs/{id}/download")
    public ResponseEntity<Resource> download(@PathVariable Long id, Principal p) {
        LogFile f = logFiles.get(id, me(p));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(f.getOriginalName()).build().toString())
                .contentType(MediaType.TEXT_PLAIN)
                .body(new FileSystemResource(logFiles.path(f)));
    }

    @GetMapping("/samples/{name:.+}")
    public ResponseEntity<byte[]> sample(@PathVariable String name) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(name).build().toString())
                .contentType(MediaType.TEXT_PLAIN)
                .body(samples.content(name));
    }

    // ------------------------------------------------------------- Module 2

    @GetMapping("/preprocess")
    public String preprocessIndex(Model model, Principal p) {
        model.addAttribute("files", logFiles.list(me(p)));
        return "preprocess/index";
    }

    @GetMapping("/preprocess/{id}")
    public String preprocess(@PathVariable Long id, Model model, Principal p) {
        LogFile f = logFiles.get(id, me(p));
        PreprocessResult r = profiler.buildProfiles(logFiles.allRecords(f));
        List<EventProfile> sample = r.getProfiles().subList(0, Math.min(10, r.getProfiles().size()));
        List<double[]> encoded = new ArrayList<>();
        List<double[]> scaled = new ArrayList<>();
        ThreatModel tm = models.activeModel().isPresent() ? models.loadActive() : null;
        for (EventProfile e : sample.subList(0, Math.min(5, sample.size()))) {
            double[] x = profiler.toFeatures(e);
            encoded.add(x);
            if (tm != null) scaled.add(tm.getScaler().transform(x));
        }
        // per-feature statistics over the file
        int d = EventProfileService.FEATURE_NAMES.size();
        double[] min = new double[d], max = new double[d], mean = new double[d];
        java.util.Arrays.fill(min, Double.MAX_VALUE);
        java.util.Arrays.fill(max, -Double.MAX_VALUE);
        for (EventProfile e : r.getProfiles()) {
            double[] x = profiler.toFeatures(e);
            for (int j = 0; j < d; j++) {
                min[j] = Math.min(min[j], x[j]);
                max[j] = Math.max(max[j], x[j]);
                mean[j] += x[j] / r.getProfiles().size();
            }
        }
        model.addAttribute("file", f);
        model.addAttribute("result", r);
        model.addAttribute("sample", sample);
        model.addAttribute("encoded", encoded);
        model.addAttribute("scaled", scaled);
        model.addAttribute("featureNames", EventProfileService.FEATURE_NAMES);
        model.addAttribute("featMin", min);
        model.addAttribute("featMax", max);
        model.addAttribute("featMean", mean);
        model.addAttribute("scalerMean", tm == null ? null : tm.getScaler().getMean());
        model.addAttribute("scalerStd", tm == null ? null : tm.getScaler().getStd());
        return "preprocess/view";
    }
}
