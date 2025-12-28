#include "KeywordScanner.h"
#include <algorithm>
#include <string>

namespace PhishingDetector {

const std::vector<std::pair<std::string, int>> KeywordScanner::SUSPICIOUS_KEYWORDS = {
    {"verify your account", 30},
    {"confirm your identity", 30},
    {"unusual activity", 25},
    {"account suspended", 40},
    {"login immediately", 35},
    {"update payment", 30},
    {"click here", 15},
    {"urgent", 10},
    {"password expiration", 25},
    {"security alert", 20},
    {"bank", 10},
    {"paypal", 15}, // often targeted
    {"amazon", 10},
    {"limited time", 15},
    {"free gift", 20},
    {"lottery", 30},
    {"winner", 20},
    {"social security", 40},
    {"credit card", 30}
};

std::vector<std::string> KeywordScanner::scan(const std::string& input, int& score) {
    std::vector<std::string> indicators;
    std::string lowerInput = input;
    std::transform(lowerInput.begin(), lowerInput.end(), lowerInput.begin(), ::tolower);

    for (const auto& kv : SUSPICIOUS_KEYWORDS) {
        if (lowerInput.find(kv.first) != std::string::npos) {
            indicators.push_back("Contains suspicious keyword: \"" + kv.first + "\"");
            score += kv.second;
        }
    }

    return indicators;
}

} // namespace PhishingDetector
