#include <iostream>
#include <string>
#include <limits>
#include "Analyzer.h"

void printHeader() {
    std::cout << "============================================" << std::endl;
    std::cout << "   Phishing Detection System (Console)      " << std::endl;
    std::cout << "============================================" << std::endl;
}

int main() {
    PhishingDetector::Analyzer analyzer;
    std::string input;
    
    printHeader();

    while (true) {
        std::cout << "\nEnter URL or Email content to analyze (or 'exit' to quit):" << std::endl;
        std::cout << "> ";
        
        std::getline(std::cin, input);

        if (input == "exit") {
            break;
        }

        if (input.empty()) {
            continue;
        }

        std::cout << "\nAnalyzing..." << std::endl;
        PhishingDetector::AnalysisResult result = analyzer.analyze(input);

        std::cout << "--------------------------------------------" << std::endl;
        std::cout << "Result: " << result.getRiskLevelString() << std::endl;
        std::cout << "Risk Score: " << result.riskScore << "/100" << std::endl;
        
        if (result.indicators.empty()) {
            std::cout << "No suspicious indicators found." << std::endl;
        } else {
            std::cout << "Detected Indicators:" << std::endl;
            for (const auto& ind : result.indicators) {
                std::cout << " - " << ind << std::endl;
            }
        }
        std::cout << "--------------------------------------------" << std::endl;

        analyzer.saveReport(result, "console_detection_report.txt");
        std::cout << "[Report saved to console_detection_report.txt]" << std::endl;
    }

    return 0;
}
