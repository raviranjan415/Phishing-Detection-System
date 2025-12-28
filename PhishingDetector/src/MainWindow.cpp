#include "MainWindow.h"
#include <QMessageBox>
#include <QStyle>
#include <QApplication>
#include <QDesktopWidget>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setupUi();
}

MainWindow::~MainWindow() {
}

void MainWindow::setupUi() {
    QWidget *centralWidget = new QWidget(this);
    setCentralWidget(centralWidget);
    setWindowTitle("Phishing Detection System");
    resize(600, 500);

    // Layouts
    QVBoxLayout *mainLayout = new QVBoxLayout(centralWidget);
    mainLayout->setSpacing(15);
    mainLayout->setContentsMargins(20, 20, 20, 20);

    // Header
    QLabel *headerLabel = new QLabel("Phishing & Malicious URL Detector", this);
    headerLabel->setStyleSheet("font-size: 18px; font-weight: bold; color: #333;");
    headerLabel->setAlignment(Qt::AlignCenter);
    mainLayout->addWidget(headerLabel);

    // Input Area
    QLabel *inputLabel = new QLabel("Enter URL or Email Content:", this);
    inputField = new QLineEdit(this);
    inputField->setPlaceholderText("https://example.com or suspicious email text...");
    inputField->setStyleSheet("padding: 8px; font-size: 14px; border: 1px solid #ccc; border-radius: 4px;");
    
    mainLayout->addWidget(inputLabel);
    mainLayout->addWidget(inputField);

    // Analyze Button
    analyzeButton = new QPushButton("Analyze", this);
    analyzeButton->setStyleSheet(
        "QPushButton { background-color: #007bff; color: white; padding: 10px; font-size: 14px; border-radius: 4px; font-weight: bold; }"
        "QPushButton:hover { background-color: #0056b3; }"
        "QPushButton:pressed { background-color: #004085; }"
    );
    connect(analyzeButton, &QPushButton::clicked, this, &MainWindow::onAnalyzeClicked);
    mainLayout->addWidget(analyzeButton);

    // Separator
    QFrame *line = new QFrame();
    line->setFrameShape(QFrame::HLine);
    line->setFrameShadow(QFrame::Sunken);
    mainLayout->addWidget(line);

    // Results Area
    resultLabel = new QLabel("Ready to analyze", this);
    resultLabel->setAlignment(Qt::AlignCenter);
    resultLabel->setStyleSheet("font-size: 16px; font-weight: bold; color: #555;");
    mainLayout->addWidget(resultLabel);

    scoreBar = new QProgressBar(this);
    scoreBar->setRange(0, 100);
    scoreBar->setValue(0);
    scoreBar->setTextVisible(true);
    scoreBar->setStyleSheet("QProgressBar { border: 1px solid #bbb; border-radius: 5px; text-align: center; } QProgressBar::chunk { background-color: #28a745; }");
    mainLayout->addWidget(scoreBar);

    QLabel *detailsLabel = new QLabel("Detection Details:", this);
    mainLayout->addWidget(detailsLabel);

    detailsArea = new QTextEdit(this);
    detailsArea->setReadOnly(true);
    detailsArea->setStyleSheet("background-color: #f8f9fa; border: 1px solid #ddd; padding: 5px;");
    mainLayout->addWidget(detailsArea);
}

void MainWindow::onAnalyzeClicked() {
    QString input = inputField->text().trimmed();
    if (input.isEmpty()) {
        QMessageBox::warning(this, "Input Error", "Please enter a URL or email content to analyze.");
        return;
    }

    // UI Feedback
    resultLabel->setText("Analyzing...");
    analyzeButton->setEnabled(false);
    QApplication::processEvents(); // Keep UI responsive

    // Perform Analysis
    PhishingDetector::AnalysisResult result = analyzer.analyze(input.toStdString());

    // Update UI
    updateResultDisplay(result);

    // Save Report
    analyzer.saveReport(result, "detection_report.txt");
    
    analyzeButton->setEnabled(true);
}

void MainWindow::updateResultDisplay(const PhishingDetector::AnalysisResult& result) {
    // Update Score Bar
    scoreBar->setValue(result.riskScore);
    
    // Color Coding based on Risk Level
    QString color;
    QString statusText;
    
    switch (result.level) {
        case PhishingDetector::RiskLevel::LEGITIMATE:
            color = "#28a745"; // Green
            statusText = "✅ Legitimate";
            scoreBar->setStyleSheet("QProgressBar { border: 1px solid #bbb; border-radius: 5px; text-align: center; } QProgressBar::chunk { background-color: #28a745; }");
            break;
        case PhishingDetector::RiskLevel::SUSPICIOUS:
            color = "#ffc107"; // Yellow/Orange
            statusText = "⚠ Suspicious";
            scoreBar->setStyleSheet("QProgressBar { border: 1px solid #bbb; border-radius: 5px; text-align: center; } QProgressBar::chunk { background-color: #ffc107; }");
            break;
        case PhishingDetector::RiskLevel::PHISHING:
            color = "#dc3545"; // Red
            statusText = "🚨 Phishing";
            scoreBar->setStyleSheet("QProgressBar { border: 1px solid #bbb; border-radius: 5px; text-align: center; } QProgressBar::chunk { background-color: #dc3545; }");
            break;
    }

    resultLabel->setText(statusText);
    resultLabel->setStyleSheet("font-size: 20px; font-weight: bold; color: " + color + ";");

    // Details
    QString details;
    details += "<b>Risk Score:</b> " + QString::number(result.riskScore) + "/100<br>";
    details += "<b>Classification:</b> " + QString::fromStdString(result.getRiskLevelString()) + "<br><br>";
    
    if (result.indicators.empty()) {
        details += "No suspicious indicators found.";
    } else {
        details += "<b>Detected Indicators:</b><ul>";
        for (const auto& ind : result.indicators) {
            details += "<li>" + QString::fromStdString(ind) + "</li>";
        }
        details += "</ul>";
    }

    detailsArea->setHtml(details);
}
