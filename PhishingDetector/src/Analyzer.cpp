#include "Analyzer.h"
#include "URLChecks.h"
#include "KeywordScanner.h"
#include "ScoreEngine.h"
#include <fstream>
#include <iostream>
#include <algorithm>

namespace PhishingDetector {

AnalysisResult Analyzer::analyze(const std::string& input) {
    AnalysisResult result;
    result.input = input;
    result.timestamp = AnalysisResult::getCurrentTimestamp();
    result.riskScore = 0;

    // Determine if input is URL or Email Content
    // Simple heuristic: if it starts with http or contains www, treat as URL primarily
    // But we run keyword scan on everything anyway.
    
    // 1. URL Analysis
    std::vector<std::string> urlIndicators = URLChecks::analyzeURL(input, result.riskScore);
    result.indicators.insert(result.indicators.end(), urlIndicators.begin(), urlIndicators.end());

    // 2. Keyword Analysis
    std::vector<std::string> keywordIndicators = KeywordScanner::scan(input, result.riskScore);
    result.indicators.insert(result.indicators.end(), keywordIndicators.begin(), keywordIndicators.end());

    // Cap score at 100
    if (result.riskScore > 100) result.riskScore = 100;

    // 3. Classification
    result.level = ScoreEngine::classify(result.riskScore);

    return result;
}

void Analyzer::saveReport(const AnalysisResult& result, const std::string& filename) {
    std::ofstream outFile(filename, std::ios::app); // Append mode
    if (outFile.is_open()) {
        outFile << "----------------------------------------\n";
        outFile << "Phishing Detection Report\n";
        outFile << "Timestamp: " << result.timestamp << "\n";
        outFile << "Input Analyzed: " << result.input << "\n";
        outFile << "Risk Score: " << result.riskScore << "/100\n";
        outFile << "Classification: " << result.getRiskLevelString() << "\n";
        outFile << "Detected Indicators:\n";
        if (result.indicators.empty()) {
            outFile << " - None\n";
        } else {
            for (const auto& ind : result.indicators) {
                outFile << " - " << ind << "\n";
            }
        }
        outFile << "----------------------------------------\n\n";
        outFile.close();
    } else {
        std::cerr << "Error: Unable to open file for writing report: " << filename << std::endl;
    }
}

} // namespace PhishingDetector
