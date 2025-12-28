#ifndef URLCHECKS_H
#define URLCHECKS_H

#include <string>
#include <vector>

namespace PhishingDetector {

class URLChecks {
public:
    // Analyzes the URL and returns a list of found indicators.
    // Adds to the score based on findings.
    static std::vector<std::string> analyzeURL(const std::string& url, int& score);

private:
    static bool isIPAddress(const std::string& host);
    static bool hasSuspiciousChars(const std::string& url);
    static bool isHTTPS(const std::string& url);
    static bool isShortenedURL(const std::string& url);
    static std::string extractHost(const std::string& url);
};

} // namespace PhishingDetector

#endif // URLCHECKS_H
