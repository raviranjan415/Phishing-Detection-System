#include "ScoreEngine.h"

namespace PhishingDetector {

RiskLevel ScoreEngine::classify(int totalScore) {
    if (totalScore >= 70) {
        return RiskLevel::PHISHING;
    } else if (totalScore >= 30) {
        return RiskLevel::SUSPICIOUS;
    } else {
        return RiskLevel::LEGITIMATE;
    }
}

} // namespace PhishingDetector
