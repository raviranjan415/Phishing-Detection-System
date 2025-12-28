#ifndef SCOREENGINE_H
#define SCOREENGINE_H

#include "Utils.h"

namespace PhishingDetector {

class ScoreEngine {
public:
    static RiskLevel classify(int totalScore);
};

} // namespace PhishingDetector

#endif // SCOREENGINE_H
