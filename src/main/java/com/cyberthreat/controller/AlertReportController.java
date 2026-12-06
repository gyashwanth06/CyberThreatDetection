package com.cyberthreat.controller;

import com.cyberthreat.entity.Alert;
import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.User;
import com.cyberthreat.repository.AlertRepository;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.DetectionService;
import com.cyberthreat.service.ReportService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.security.Principal;

/** Module 4 - security alerts and downloadable detection reports. */
@Controller
public class AlertReportController {

    private final UserRepository users;
    private final AlertRepository alerts;
    private final DetectionService detection;
    private final ReportService reports;

    public AlertReportController(UserRepository users, AlertRepository alerts, DetectionService detection,
                                 ReportService reports) {
        this.users = users;
        this.alerts = alerts;
        this.detection = detection;
        this.reports = reports;
    }

    private User me(Principal p) {
        return GlobalControllerAdvice.current(users, p);
    }

    @GetMapping("/alerts")
    public String alerts(@RequestParam(defaultValue = "all") String filter, @RequestParam(defaultValue = "0") int page,
                         Model model, Principal p) {
        User me = me(p);
        PageRequest pr = PageRequest.of(Math.max(0, page), 20);
        Page<Alert> result = switch (filter) {
            case "HIGH", "MEDIUM" -> alerts.findByOwnerAndSeverityOrderByCreatedAtDesc(me, filter, pr);
            case "open" -> alerts.findByOwnerAndAcknowledgedFalseOrderByCreatedAtDesc(me, pr);
            default -> alerts.findByOwnerOrderByCreatedAtDesc(me, pr);
        };
        model.addAttribute("page", result);
        model.addAttribute("filter", filter);
        return "alerts";
    }

    @PostMapping("/alerts/{id}/ack")
    public String ack(@PathVariable Long id, Principal p, RedirectAttributes ra) {
        Alert a = alerts.findById(id).filter(x -> x.getOwner().getId().equals(me(p).getId()))
                .orElseThrow(() -> new IllegalArgumentException("Alert not found"));
        a.setAcknowledged(true);
        alerts.save(a);
        ra.addFlashAttribute("success", "Alert acknowledged");
        return "redirect:/alerts";
    }

    @PostMapping("/alerts/ack-all")
    @Transactional
    public String ackAll(Principal p, RedirectAttributes ra) {
        int n = alerts.acknowledgeAll(me(p));
        ra.addFlashAttribute("success", n + " alerts acknowledged");
        return "redirect:/alerts";
    }

    @GetMapping("/reports")
    public String reports(Model model, Principal p) {
        model.addAttribute("runs", detection.runs(me(p)));
        return "reports";
    }

    @GetMapping("/reports/{id}/pdf")
    public ResponseEntity<byte[]> pdf(@PathVariable Long id, Principal p) {
        User me = me(p);
        AnalysisRun run = detection.run(id, me);
        return file(reports.pdf(run, me.getFullName()), "threat-report-" + id + ".pdf", MediaType.APPLICATION_PDF);
    }

    @GetMapping("/reports/{id}/csv")
    public ResponseEntity<byte[]> csv(@PathVariable Long id, Principal p) {
        AnalysisRun run = detection.run(id, me(p));
        return file(reports.csv(run), "threat-detections-" + id + ".csv", MediaType.parseMediaType("text/csv"));
    }

    private static ResponseEntity<byte[]> file(byte[] body, String name, MediaType type) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(name).build().toString())
                .contentType(type).body(body);
    }
}
