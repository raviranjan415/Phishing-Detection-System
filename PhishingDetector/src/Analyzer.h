#ifndef ANALYZER_H
#define ANALYZER_H

#include <string>
#include "Utils.h"

namespace PhishingDetector {

class Analyzer {
public:
    AnalysisResult analyze(const std::string& input);
    void saveReport(const AnalysisResult& result, const std::string& filename);
};

} // namespace PhishingDetector

#endif // ANALYZER_H
