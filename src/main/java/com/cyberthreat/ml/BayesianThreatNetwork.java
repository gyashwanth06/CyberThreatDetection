package com.cyberthreat.ml;

/**
 * Bayesian inference layer modelled as a Directed Acyclic Graph (DAG).
 *
 * <pre>
 *          ANN confidence  (prior belief)
 *                 |
 *                 v
 *            [ THREAT ]
 *     /    /    |     |    \     \
 *    v    v     v     v     v     v
 *   E1   E2    E3    E4    E5 ... En      (observable evidence nodes)
 * </pre>
 *
 * The root node THREAT receives its prior probability from the ANN (1 - P(Normal)).
 * Each evidence node Ei is conditionally dependent only on THREAT; its conditional
 * probability tables P(Ei | Threat) and P(Ei | No-Threat) are learned from the labelled training
 * data with Laplace smoothing. The posterior is computed with Bayes' theorem:
 *
 * <pre>
 *  P(T | E) = P(T) * prod P(Ei | T) / [ P(T) * prod P(Ei | T) + P(~T) * prod P(Ei | ~T) ]
 * </pre>
 *
 * evaluated in log-odds form. Because the ANN already observed the raw features, the evidence
 * likelihood ratios are tempered with an evidence weight (default 0.5) to avoid double counting.
 */
public class BayesianThreatNetwork {

    /** Observable evidence nodes of the DAG. */
    public enum Evidence {
        HIGH_TRAFFIC_RATE("High traffic rate", "20 or more events from the same source in one minute"),
        PORT_SCAN_PATTERN("Port-scan pattern", "10 or more distinct destination ports from one source in one minute"),
        LARGE_PAYLOAD("Large payload", "Request size of 5000 bytes or more"),
        SUSPICIOUS_PORT("Suspicious port", "Destination port commonly used by malware / backdoors"),
        FAILED_LOGINS("Failed logins", "3 or more failed login attempts"),
        OFF_HOURS("Off-hours activity", "Event between 22:00 and 05:59"),
        EXTERNAL_SOURCE("External source", "Source IP is not a private (internal) address"),
        LONG_CONNECTION("Long connection", "Event duration of 5000 ms or more");

        private final String title;
        private final String description;

        Evidence(String title, String description) {
            this.title = title;
            this.description = description;
        }

        public String getTitle() { return title; }
        public String getDescription() { return description; }
    }

    /** P(Ei = true | Threat). */
    private double[] pGivenThreat;
    /** P(Ei = true | No threat). */
    private double[] pGivenSafe;
    private double evidenceWeight = 0.5;

    /** Learns the conditional probability tables from labelled evidence vectors. */
    public void fit(boolean[][] evidence, boolean[] isThreat) {
        int k = Evidence.values().length;
        pGivenThreat = new double[k];
        pGivenSafe = new double[k];
        int nT = 0, nS = 0;
        double[] cT = new double[k], cS = new double[k];
        for (int i = 0; i < evidence.length; i++) {
            if (isThreat[i]) nT++; else nS++;
            for (int j = 0; j < k; j++) {
                if (!evidence[i][j]) continue;
                if (isThreat[i]) cT[j]++; else cS[j]++;
            }
        }
        for (int j = 0; j < k; j++) { // Laplace smoothing
            pGivenThreat[j] = (cT[j] + 1) / (nT + 2.0);
            pGivenSafe[j] = (cS[j] + 1) / (nS + 2.0);
        }
    }

    /**
     * Computes the posterior threat probability.
     *
     * @param annThreatProbability prior from the ANN, i.e. 1 - P(Normal)
     * @param e                    observed evidence values
     */
    public double posterior(double annThreatProbability, boolean[] e) {
        double prior = Math.min(0.995, Math.max(0.005, annThreatProbability));
        double logOdds = Math.log(prior / (1 - prior));
        for (int j = 0; j < e.length; j++) {
            double pt = e[j] ? pGivenThreat[j] : 1 - pGivenThreat[j];
            double ps = e[j] ? pGivenSafe[j] : 1 - pGivenSafe[j];
            logOdds += evidenceWeight * Math.log(pt / ps);
        }
        return Activation.sigmoid(logOdds);
    }

    /** Likelihood ratio P(Ei|T)/P(Ei|~T) when the evidence is observed. */
    public double likelihoodRatio(int j) {
        return pGivenThreat[j] / pGivenSafe[j];
    }

    public double[] getPGivenThreat() { return pGivenThreat; }
    public void setPGivenThreat(double[] p) { this.pGivenThreat = p; }
    public double[] getPGivenSafe() { return pGivenSafe; }
    public void setPGivenSafe(double[] p) { this.pGivenSafe = p; }
    public double getEvidenceWeight() { return evidenceWeight; }
    public void setEvidenceWeight(double evidenceWeight) { this.evidenceWeight = evidenceWeight; }
}
