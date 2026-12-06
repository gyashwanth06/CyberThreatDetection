package com.cyberthreat.controller;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.ThreatAssessment;
import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.User;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.DetectionService;
import com.cyberthreat.service.EventProfileService;
import com.cyberthreat.service.LogFileService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.security.Principal;
import java.util.List;

/** Module 3/4 - running detection, viewing results and the single-event live check. */
@Controller
@RequestMapping("/detect")
public class DetectionController {

    private final UserRepository users;
    private final DetectionService detection;
    private final LogFileService logFiles;

    public DetectionController(UserRepository users, DetectionService detection, LogFileService logFiles) {
        this.users = users;
        this.detection = detection;
        this.logFiles = logFiles;
    }

    private User me(Principal p) {
        return GlobalControllerAdvice.current(users, p);
    }

    @GetMapping
    public String index(@RequestParam(required = false) Long fileId, Model model, Principal p) {
        User me = me(p);
        model.addAttribute("files", logFiles.list(me));
        model.addAttribute("runs", detection.runs(me));
        model.addAttribute("selectedFile", fileId);
        return "detect/index";
    }

    @PostMapping("/run")
    public String run(@RequestParam Long fileId, Principal p, RedirectAttributes ra) {
        AnalysisRun run = detection.analyze(fileId, me(p));
        ra.addFlashAttribute("success", String.format("Analysis complete: %d events, %d malicious, %d alerts generated (%d ms)",
                run.getTotalEvents(), run.getMaliciousCount(), run.getAlertsGenerated(), run.getProcessingMillis()));
        return "redirect:/detect/results/" + run.getId();
    }

    @GetMapping("/results/{id}")
    public String results(@PathVariable Long id, @RequestParam(defaultValue = "all") String filter,
                          @RequestParam(defaultValue = "0") int page, Model model, Principal p) {
        AnalysisRun run = detection.run(id, me(p));
        model.addAttribute("run", run);
        model.addAttribute("filter", filter);
        model.addAttribute("page", detection.detections(run, filter, page, 25));
        model.addAttribute("topAttackers", detection.topAttackers(run));
        List<Object[]> protocols = detection.maliciousByProtocol(run);
        model.addAttribute("protoLabels", protocols.stream().map(o -> String.valueOf(o[0])).toList());
        model.addAttribute("protoCounts", protocols.stream().map(o -> ((Number) o[1]).longValue()).toList());
        return "detect/results";
    }

    @PostMapping("/results/{id}/delete")
    public String deleteRun(@PathVariable Long id, Principal p, RedirectAttributes ra) {
        detection.deleteRun(id, me(p));
        ra.addFlashAttribute("success", "Analysis #" + id + " deleted");
        return "redirect:/detect";
    }

    @GetMapping("/live")
    public String liveForm(Model model) {
        model.addAttribute("protocols", EventProfileService.PROTOCOLS);
        return "detect/live";
    }

    @PostMapping("/live")
    public String live(@RequestParam String ip, @RequestParam String protocol, @RequestParam double requestSize,
                       @RequestParam double duration, @RequestParam(required = false) Integer destPort,
                       @RequestParam(defaultValue = "0") int failedLogins,
                       @RequestParam(defaultValue = "1") int eventsPerMinute,
                       @RequestParam(defaultValue = "1") int distinctPorts,
                       @RequestParam(defaultValue = "12:00") String time, Model model) {
        if (!ip.matches("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"))
            throw new IllegalArgumentException("Please enter a valid IPv4 address");
        if (requestSize < 0 || duration < 0 || failedLogins < 0 || eventsPerMinute < 1 || distinctPorts < 1)
            throw new IllegalArgumentException("Numeric values cannot be negative");
        EventProfile e = buildProfile(ip, protocol, requestSize, duration, destPort, failedLogins, eventsPerMinute,
                distinctPorts, time);
        ThreatAssessment a = detection.assessSingle(e);
        model.addAttribute("protocols", EventProfileService.PROTOCOLS);
        model.addAttribute("a", a);
        model.addAttribute("form", e);
        model.addAttribute("time", time);
        return "detect/live";
    }

    static EventProfile buildProfile(String ip, String protocol, double size, double duration, Integer port,
                                     int failed, int perMinute, int distinctPorts, String time) {
        EventProfile e = new EventProfile();
        e.setSourceIp(ip.trim());
        e.setPrivateIp(EventProfileService.isPrivate(ip.trim()));
        e.setProtocol(EventProfileService.normaliseProtocol(protocol));
        e.setRequestSize(size);
        e.setDuration(duration);
        e.setDestPort(port);
        e.setFailedLogins(failed);
        e.setSrcEventsPerMinute(perMinute);
        e.setSrcDistinctPorts(distinctPorts);
        e.setTimestamp(time);
        try {
            e.setHour(Integer.parseInt(time.split(":")[0]) % 24);
        } catch (Exception ex) {
            e.setHour(-1);
        }
        return e;
    }
}
