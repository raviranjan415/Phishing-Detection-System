#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QProgressBar>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QWidget>
#include "Analyzer.h"

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void onAnalyzeClicked();

private:
    void setupUi();
    void updateResultDisplay(const PhishingDetector::AnalysisResult& result);

    QLineEdit *inputField;
    QPushButton *analyzeButton;
    QLabel *resultLabel;
    QProgressBar *scoreBar;
    QTextEdit *detailsArea;
    
    PhishingDetector::Analyzer analyzer;
};

#endif // MAINWINDOW_H
