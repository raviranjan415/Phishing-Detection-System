#ifndef KEYWORDSCANNER_H
#define KEYWORDSCANNER_H

#include <string>
#include <vector>
#include <utility>

namespace PhishingDetector {

class KeywordScanner {
public:
    static std::vector<std::string> scan(const std::string& input, int& score);

private:
    // Pair of keyword and its risk weight
    static const std::vector<std::pair<std::string, int>> SUSPICIOUS_KEYWORDS;
};

} // namespace PhishingDetector

#endif // KEYWORDSCANNER_H
