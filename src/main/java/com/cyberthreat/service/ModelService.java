package com.cyberthreat.service;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.ModelReport;
import com.cyberthreat.dto.PreprocessResult;
import com.cyberthreat.dto.ThreatAssessment;
import com.cyberthreat.entity.LogRecord;
import com.cyberthreat.entity.TrainedModel;
import com.cyberthreat.ml.*;
import com.cyberthreat.ml.BayesianThreatNetwork.Evidence;
import com.cyberthreat.repository.TrainedModelRepository;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;

/**
 * Module 3 - ANN Cyber Threat Detection (training, evaluation and prediction) together with
 * the Bayesian inference step of Module 4.
 */
@Service
public class ModelService {

    private static final Logger log = LoggerFactory.getLogger(ModelService.class);
    public static final int CLASSES = ThreatClass.values().length;

    private final TrainedModelRepository repository;
    private final EventProfileService profiler;
    private final ObjectMapper mapper = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private volatile Long cachedId;
    private volatile ThreatModel cached;

    public ModelService(TrainedModelRepository repository, EventProfileService profiler) {
        this.repository = repository;
        this.profiler = profiler;
    }

    /** Training hyper-parameters chosen on the "Train Model" screen. */
    public record TrainingOptions(int hidden1, int hidden2, int epochs, double learningRate, int batchSize,
                                  double testSplit) {
        public static TrainingOptions defaults() {
            return new TrainingOptions(64, 32, 40, 0.003, 32, 0.2);
        }
    }

    @Transactional
    public TrainedModel train(List<LogRecord> records, String datasetName, TrainingOptions o, String user) {
        long t0 = System.currentTimeMillis();
        PreprocessResult pre = profiler.buildProfiles(records);
        List<EventProfile> profiles = new ArrayList<>();
        List<Integer> labels = new ArrayList<>();
        for (EventProfile p : pre.getProfiles()) {
            ThreatClass c = ThreatClass.fromLabel(p.getLabel());
            if (c != null) {
                profiles.add(p);
                labels.add(c.ordinal());
            }
        }
        if (profiles.size() < 50) {
            throw new IllegalArgumentException("Dataset needs at least 50 labelled valid records (found "
                    + profiles.size() + "). Add a 'label' column with Normal / DDoS / Malware / Phishing / Suspicious.");
        }

        // stratified train / test split
        Random rnd = new Random(42);
        Map<Integer, List<Integer>> byClass = new TreeMap<>();
        for (int i = 0; i < labels.size(); i++) byClass.computeIfAbsent(labels.get(i), k -> new ArrayList<>()).add(i);
        List<Integer> trainIdx = new ArrayList<>(), testIdx = new ArrayList<>();
        for (List<Integer> idx : byClass.values()) {
            Collections.shuffle(idx, rnd);
            int nTest = (int) Math.round(idx.size() * o.testSplit());
            testIdx.addAll(idx.subList(0, nTest));
            trainIdx.addAll(idx.subList(nTest, idx.size()));
        }
        Collections.shuffle(trainIdx, rnd);

        double[][] rawTrain = new double[trainIdx.size()][], rawTest = new double[testIdx.size()][];
        int[] yTrain = new int[trainIdx.size()], yTest = new int[testIdx.size()];
        boolean[][] evTrain = new boolean[trainIdx.size()][], evTest = new boolean[testIdx.size()][];
        for (int i = 0; i < trainIdx.size(); i++) {
            EventProfile p = profiles.get(trainIdx.get(i));
            rawTrain[i] = profiler.toFeatures(p);
            yTrain[i] = labels.get(trainIdx.get(i));
            evTrain[i] = profiler.evidence(p);
        }
        for (int i = 0; i < testIdx.size(); i++) {
            EventProfile p = profiles.get(testIdx.get(i));
            rawTest[i] = profiler.toFeatures(p);
            yTest[i] = labels.get(testIdx.get(i));
            evTest[i] = profiler.evidence(p);
        }

        // standardisation (fit on training data only)
        StandardScaler scaler = new StandardScaler();
        scaler.fit(rawTrain);
        double[][] xTrain = scaler.transform(rawTrain), xTest = scaler.transform(rawTest);
        int d = xTrain[0].length;

        // ANN
        int[] layers = {d, o.hidden1(), o.hidden2(), CLASSES};
        NeuralNetwork net = new NeuralNetwork(layers, 2025);
        long a0 = System.currentTimeMillis();
        List<double[]> history = net.train(xTrain, yTrain, xTest, yTest, o.epochs(), o.batchSize(),
                o.learningRate(), 1e-4, 99);
        long annMillis = System.currentTimeMillis() - a0;
        double[][] annProba = predictAll(xTest, net::predictProba);
        ClassificationMetrics annMetrics = ClassificationMetrics.compute(yTest, annProba, CLASSES, ThreatClass.labels());

        // Bayesian network CPTs
        boolean[] threat = new boolean[yTrain.length];
        for (int i = 0; i < yTrain.length; i++) threat[i] = yTrain[i] != ThreatClass.NORMAL.ordinal();
        BayesianThreatNetwork bayes = new BayesianThreatNetwork();
        bayes.fit(evTrain, threat);

        ModelReport report = new ModelReport();
        report.setAnn(annMetrics);
        report.setHistory(history);
        for (ThreatClass c : ThreatClass.values()) report.getClassDistribution().put(c.getLabel(), 0);
        for (int y : labels) report.getClassDistribution().merge(ThreatClass.values()[y].getLabel(), 1, Integer::sum);
        report.getComparison().add(new ModelReport.AlgorithmResult(
                "ANN (" + o.hidden1() + "-" + o.hidden2() + ", ReLU, Softmax)", annMetrics, annMillis));

        // baselines for comparison
        long b0 = System.currentTimeMillis();
        SoftmaxRegression lr = new SoftmaxRegression(d, CLASSES, 11);
        lr.fit(xTrain, yTrain, Math.max(10, o.epochs() / 2), 0.01);
        long lrMillis = System.currentTimeMillis() - b0;
        report.getComparison().add(new ModelReport.AlgorithmResult("Logistic Regression",
                ClassificationMetrics.compute(yTest, predictAll(xTest, lr::predictProba), CLASSES, ThreatClass.labels()),
                lrMillis));
        b0 = System.currentTimeMillis();
        GaussianNaiveBayes nb = new GaussianNaiveBayes();
        nb.fit(xTrain, yTrain, CLASSES);
        long nbMillis = System.currentTimeMillis() - b0;
        report.getComparison().add(new ModelReport.AlgorithmResult("Gaussian Naive Bayes",
                ClassificationMetrics.compute(yTest, predictAll(xTest, nb::predictProba), CLASSES, ThreatClass.labels()),
                nbMillis));

        // binary threat detection: ANN only vs ANN + Bayesian inference
        int[] a = new int[4], b = new int[4]; // tp, fp, tn, fn
        for (int i = 0; i < yTest.length; i++) {
            boolean actual = yTest[i] != ThreatClass.NORMAL.ordinal();
            double prior = 1 - annProba[i][ThreatClass.NORMAL.ordinal()];
            count(a, actual, prior >= 0.5);
            count(b, actual, bayes.posterior(prior, evTest[i]) >= 0.5);
        }
        report.setAnnOnly(new ModelReport.BinaryResult(a[0], a[1], a[2], a[3]));
        report.setAnnBayes(new ModelReport.BinaryResult(b[0], b[1], b[2], b[3]));
        Evidence[] ev = Evidence.values();
        for (int j = 0; j < ev.length; j++) {
            report.getBayesNodes().add(new ModelReport.BayesNode(ev[j].getTitle(), ev[j].getDescription(),
                    bayes.getPGivenThreat()[j], bayes.getPGivenSafe()[j]));
        }

        TrainedModel m = new TrainedModel();
        m.setName("ANN-" + (repository.count() + 1));
        m.setDatasetName(datasetName);
        m.setArchitecture(d + " -> " + o.hidden1() + " (ReLU) -> " + o.hidden2() + " (ReLU) -> " + CLASSES + " (Softmax)");
        m.setEpochs(o.epochs());
        m.setLearningRate(o.learningRate());
        m.setBatchSize(o.batchSize());
        m.setTrainSize(yTrain.length);
        m.setTestSize(yTest.length);
        m.setParameters(net.parameterCount());
        m.setAccuracy(annMetrics.getAccuracy());
        m.setPrecisionScore(annMetrics.getPrecision());
        m.setRecall(annMetrics.getRecall());
        m.setF1(annMetrics.getF1());
        m.setAuc(annMetrics.getAuc());
        m.setTrainedBy(user);
        try {
            m.setMetricsJson(mapper.writeValueAsString(report));
            m.setModelJson(mapper.writeValueAsString(new ThreatModel(net, scaler, bayes)));
        } catch (Exception e) {
            throw new IllegalStateException("Could not serialise model", e);
        }
        m.setTrainingMillis(System.currentTimeMillis() - t0);
        repository.findAll().forEach(x -> x.setActive(false));
        m.setActive(true);
        m = repository.save(m);
        log.info("Trained {} on {} records: accuracy={}", m.getName(), profiles.size(), m.getAccuracy());
        return m;
    }

    private static void count(int[] c, boolean actual, boolean predicted) {
        if (actual && predicted) c[0]++;
        else if (!actual && predicted) c[1]++;
        else if (!actual) c[2]++;
        else c[3]++;
    }

    private static double[][] predictAll(double[][] X, java.util.function.Function<double[], double[]> f) {
        double[][] r = new double[X.length][];
        for (int i = 0; i < X.length; i++) r[i] = f.apply(X[i]);
        return r;
    }

    // ------------------------------------------------------------------ prediction

    public Optional<TrainedModel> activeModel() {
        return repository.findFirstByActiveTrue();
    }

    public ThreatModel loadActive() {
        TrainedModel m = activeModel().orElseThrow(
                () -> new IllegalStateException("No trained model available. Please train the ANN model first."));
        if (!m.getId().equals(cachedId)) {
            try {
                cached = mapper.readValue(m.getModelJson(), ThreatModel.class);
                cachedId = m.getId();
            } catch (Exception e) {
                throw new IllegalStateException("Stored model is corrupted", e);
            }
        }
        return cached;
    }

    public ModelReport report(TrainedModel m) {
        try {
            return mapper.readValue(m.getMetricsJson(), ModelReport.class);
        } catch (Exception e) {
            return new ModelReport();
        }
    }

    /**
     * ANN prediction followed by Bayesian inference, threat scoring and severity assignment.
     */
    public ThreatAssessment assess(EventProfile p, ThreatModel model) {
        double[] x = model.getScaler().transform(profiler.toFeatures(p));
        double[] proba = model.getNetwork().predictProba(x);
        int annIdx = Activation.argmax(proba);
        ThreatClass annClass = ThreatClass.values()[annIdx];

        ThreatAssessment a = new ThreatAssessment();
        a.setProfile(p);
        a.setAnnClass(annClass.getLabel());
        a.setAnnConfidence(proba[annIdx]);
        Map<String, Double> probs = new LinkedHashMap<>();
        for (ThreatClass c : ThreatClass.values()) probs.put(c.getLabel(), proba[c.ordinal()]);
        a.setClassProbabilities(probs);

        double prior = 1 - proba[ThreatClass.NORMAL.ordinal()];
        boolean[] ev = profiler.evidence(p);
        double posterior = model.getBayes().posterior(prior, ev);
        a.setAnnThreatProbability(prior);
        a.setThreatProbability(posterior);
        a.setEvidence(profiler.evidenceTitles(ev));

        boolean malicious = posterior >= 0.5;
        a.setMalicious(malicious);
        ThreatClass type = ThreatClass.NORMAL;
        if (malicious) {
            if (annClass != ThreatClass.NORMAL) {
                type = annClass;
            } else { // Bayesian evidence overrides a "normal" ANN verdict -> most likely attack class
                int best = -1;
                for (int i = 1; i < proba.length; i++) if (best < 0 || proba[i] > proba[best]) best = i;
                type = proba[best] >= 0.15 ? ThreatClass.values()[best] : ThreatClass.SUSPICIOUS;
            }
        }
        a.setAttackType(type.getLabel());
        double score = malicious ? 100 * posterior * (0.75 + 0.25 * type.getImpact()) : 100 * posterior * 0.5;
        a.setThreatScore(score);
        a.setSeverity(!malicious ? "NONE" : score >= 85 ? "HIGH" : score >= 65 ? "MEDIUM" : "LOW");
        return a;
    }
}
