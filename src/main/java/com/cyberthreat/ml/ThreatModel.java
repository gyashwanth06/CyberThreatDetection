package com.cyberthreat.ml;

/** Everything needed at prediction time; serialised as JSON and stored in the database. */
public class ThreatModel {

    private NeuralNetwork network;
    private StandardScaler scaler;
    private BayesianThreatNetwork bayes;

    public ThreatModel() {
    }

    public ThreatModel(NeuralNetwork network, StandardScaler scaler, BayesianThreatNetwork bayes) {
        this.network = network;
        this.scaler = scaler;
        this.bayes = bayes;
    }

    public NeuralNetwork getNetwork() { return network; }
    public void setNetwork(NeuralNetwork network) { this.network = network; }
    public StandardScaler getScaler() { return scaler; }
    public void setScaler(StandardScaler scaler) { this.scaler = scaler; }
    public BayesianThreatNetwork getBayes() { return bayes; }
    public void setBayes(BayesianThreatNetwork bayes) { this.bayes = bayes; }
}
