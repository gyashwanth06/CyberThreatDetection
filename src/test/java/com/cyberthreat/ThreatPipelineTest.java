package com.cyberthreat;

import com.cyberthreat.dto.ModelReport;
import com.cyberthreat.dto.PreprocessResult;
import com.cyberthreat.entity.TrainedModel;
import com.cyberthreat.ml.NeuralNetwork;
import com.cyberthreat.repository.TrainedModelRepository;
import com.cyberthreat.service.*;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/** Unit tests for the parsing, preprocessing and ANN training pipeline (no Spring context needed). */
class ThreatPipelineTest {

    private final DatasetGenerator generator = new DatasetGenerator();
    private final LogParser parser = new LogParser();
    private final EventProfileService profiler = new EventProfileService();

    private LogParser.ParseResult parse(String text) throws Exception {
        return parser.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), "t.csv", 100000);
    }

    @Test
    void parserValidatesRecords() throws Exception {
        LogParser.ParseResult r = parse("""
                timestamp,ip,protocol,request_size,duration
                10:20,192.168.1.5,TCP,450,20
                10:21,192.168.1.8,HTTP,1200,80
                10:22,192.168.1.300,TCP,450,20
                10:23,10.0.0.1,UDP,abc,20
                10:24,10.0.0.2,DNS,,15
                """);
        assertEquals(5, r.total);
        assertEquals(3, r.valid);
        assertEquals(2, r.invalid);
        assertFalse(r.labeled);
    }

    @Test
    void parserAcceptsHeaderlessAndTabSeparatedFiles() throws Exception {
        assertEquals(2, parse("10:20,192.168.1.5,TCP,450,20\n10:21,192.168.1.8,HTTP,1200,80\n").valid);
        assertEquals(1, parse("time\tsrc_ip\tproto\tbytes\tlatency\n10:20\t10.0.0.5\tTCP\t450\t20\n").valid);
    }

    @Test
    void preprocessingRemovesDuplicatesAndImputesMissingValues() throws Exception {
        LogParser.ParseResult r = parse("""
                timestamp,ip,protocol,request_size,duration
                10:20,192.168.1.5,TCP,450,20
                10:20,192.168.1.5,TCP,450,20
                10:21,192.168.1.8,HTTP,,80
                """);
        PreprocessResult p = profiler.buildProfiles(r.records);
        assertEquals(1, p.getDuplicatesRemoved());
        assertEquals(2, p.getProfiles().size());
        assertEquals(1, p.getMissingValuesImputed());
        assertEquals(EventProfileService.FEATURE_NAMES.size(), profiler.toFeatures(p.getProfiles().get(0)).length);
    }

    @Test
    void neuralNetworkLearnsXor() {
        double[][] x = {{0, 0}, {0, 1}, {1, 0}, {1, 1}};
        int[] y = {0, 1, 1, 0};
        NeuralNetwork net = new NeuralNetwork(new int[]{2, 16, 8, 2}, 1);
        net.train(x, y, null, null, 600, 4, 0.02, 0, 1);
        for (int i = 0; i < 4; i++) assertEquals(y[i], net.predict(x[i]));
    }

    @Test
    void annAchievesHighAccuracyOnEventProfiles() throws Exception {
        String data = String.join("\n", generator.generate(6000, 7, true, 0, "2026-10-03"));
        LogParser.ParseResult r = parse(data);
        assertTrue(r.labeled);

        TrainedModelRepository repo = Mockito.mock(TrainedModelRepository.class);
        Mockito.when(repo.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));
        ModelService service = new ModelService(repo, profiler);
        TrainedModel m = service.train(r.records, "test", ModelService.TrainingOptions.defaults(), "test");
        ModelReport report = service.report(m);

        System.out.printf("ANN accuracy=%.4f precision=%.4f recall=%.4f f1=%.4f auc=%.4f%n",
                m.getAccuracy(), m.getPrecisionScore(), m.getRecall(), m.getF1(), m.getAuc());
        report.getComparison().forEach(c -> System.out.printf("  %-35s acc=%.4f f1=%.4f auc=%.4f%n",
                c.getAlgorithm(), c.getAccuracy(), c.getF1(), c.getAuc()));
        System.out.printf("  binary ANN acc=%.4f fpr=%.4f | ANN+Bayes acc=%.4f fpr=%.4f%n",
                report.getAnnOnly().getAccuracy(), report.getAnnOnly().getFalsePositiveRate(),
                report.getAnnBayes().getAccuracy(), report.getAnnBayes().getFalsePositiveRate());
        assertTrue(m.getAccuracy() > 0.9, "ANN accuracy too low: " + m.getAccuracy());
    }
}
