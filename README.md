# Cyber Threat Detection Based On Artificial Neural Networks Using Event Profiles

B.Tech CSE project (Batch 15, Section B) – a Spring Boot web application that turns raw network / security
logs into event profiles, classifies them with an Artificial Neural Network and refines each verdict with
Bayesian inference to produce a threat probability, severity, alerts, dashboards and reports.

```
Raw Logs → Event Profiling → Preprocessing → ANN → Bayesian Inference → Threat Score → Alert
```

## Requirements
* Java **17 or newer** (tested on JDK 21)
* Internet connection on the first build (Maven downloads dependencies)
* No database installation needed (embedded H2). MySQL is optional.

## Run
**Windows (one click):** double-click `run.bat`

**Command line:**
```bash
mvnw.cmd spring-boot:run          # Windows
./mvnw spring-boot:run            # Linux / macOS
```
Or build a jar:
```bash
mvnw.cmd clean package
java -jar target/cyber-threat-detection.jar
```

Open **http://localhost:8080** and sign in with **admin / admin123** (or register a new account).

On the first start the application automatically
1. creates the admin account,
2. writes sample datasets to `sample-data/`,
3. trains the default ANN model (~3 s) and
4. loads a demo analysis so the dashboard is populated.

## Using MySQL instead of H2
Edit `src/main/resources/application-mysql.properties` (username / password) and run
```bash
mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=mysql
```
The database `cyberthreatdb` and all tables are created automatically.

## Modules
| Module | Work | Main screens |
|---|---|---|
| 1. User & Log Management | Register/login, upload .csv/.txt, validation, view/delete files | Login, Upload Log, Log Files |
| 2. Event Profiling & Preprocessing | Attribute extraction, duplicates, missing values, encoding, standardisation | Event Profiling |
| 3. ANN Threat Detection | Train/test split, ANN training, prediction, attack class, confidence | ANN Model, Threat Detection, Live Check |
| 4. Bayesian Analysis, Alerts & Dashboard | Threat probability, severity, alerts, metrics, charts, reports | Dashboard, Alerts, Reports |

## Log file format
```
timestamp,ip,protocol,request_size,duration[,dest_port][,failed_logins][,label]
2026-10-03 10:20:15,192.168.1.5,TCP,450,20,80,0
```
Header optional; comma, tab, semicolon, pipe or whitespace delimiters are detected automatically.
`label` (Normal / DDoS / Malware / Phishing / Suspicious) is only needed for training files.

## REST API
```bash
curl -u admin:admin123 -H "Content-Type: application/json" -X POST http://localhost:8080/api/predict \
  -d '{"ip":"185.220.101.7","protocol":"TCP","requestSize":52000,"duration":2,"destPort":80,"eventsPerMinute":48}'
curl -u admin:admin123 http://localhost:8080/api/stats
```

## Tests
```bash
mvnw.cmd test
```

## Project structure
```
src/main/java/com/cyberthreat
├── config        Security, first-start data initialiser
├── controller    Web + REST controllers
├── dto           EventProfile, PreprocessResult, ThreatAssessment, ModelReport
├── entity        JPA entities (User, LogFile, LogRecord, TrainedModel, AnalysisRun, Detection, Alert)
├── ml            NeuralNetwork, Activation, StandardScaler, BayesianThreatNetwork, metrics, baselines
├── repository    Spring Data repositories
└── service       LogParser, EventProfileService, ModelService, DetectionService, ReportService ...
src/main/resources/templates   Thymeleaf UI
```
