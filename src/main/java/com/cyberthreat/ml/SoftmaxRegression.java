package com.cyberthreat.ml;

/**
 * Baseline classifier: multinomial logistic regression (a neural network with no hidden layer).
 * Used only to compare against the ANN.
 */
public class SoftmaxRegression {

    private final NeuralNetwork net;

    public SoftmaxRegression(int features, int classes, long seed) {
        net = new NeuralNetwork(new int[]{features, classes}, seed);
    }

    public void fit(double[][] X, int[] y, int epochs, double lr) {
        net.train(X, y, null, null, epochs, 64, lr, 0.0, 7);
    }

    public double[] predictProba(double[] x) {
        return net.predictProba(x);
    }
}
