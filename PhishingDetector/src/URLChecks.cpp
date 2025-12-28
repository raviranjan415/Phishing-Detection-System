#include "URLChecks.h"
#include <regex>
#include <algorithm>
#include <iostream>

namespace PhishingDetector {

std::vector<std::string> URLChecks::analyzeURL(const std::string& url, int& score) {
    std::vector<std::string> indicators;

    if (url.empty()) return indicators;

    std::string processedUrl = url;
    // Basic normalization could happen here

    // 1. Check for HTTPS
    if (!isHTTPS(processedUrl)) {
        indicators.push_back("URL does not use HTTPS");
        score += 20;
    }

    // 2. Extract Host
    std::string host = extractHost(processedUrl);
    
    // 3. Check for IP Address usage
    if (isIPAddress(host)) {
        indicators.push_back("URL uses IP address instead of domain name");
        score += 50;
    }

    // 4. Suspicious Characters
    if (std::count(processedUrl.begin(), processedUrl.end(), '@') > 0) {
        indicators.push_back("URL contains '@' symbol (often used to obscure target)");
        score += 40;
    }
    
    // Check for multiple dots in domain (subdomain abuse)
    if (std::count(host.begin(), host.end(), '.') > 3) {
         indicators.push_back("Domain contains excessive subdomains (multiple dots)");
         score += 20;
    }

    // 5. URL Length
    if (processedUrl.length() > 75) {
        indicators.push_back("URL is suspiciously long (>75 chars)");
        score += 15;
    }

    // 6. Shortened URL
    if (isShortenedURL(host)) {
        indicators.push_back("Uses a URL shortener service");
        score += 10;
    }

    return indicators;
}

bool URLChecks::isHTTPS(const std::string& url) {
    return url.find("https://") == 0;
}

std::string URLChecks::extractHost(const std::string& url) {
    std::string host;
    size_t start = 0;
    if (url.find("http://") == 0) start = 7;
    else if (url.find("https://") == 0) start = 8;
    
    size_t end = url.find('/', start);
    if (end == std::string::npos) {
        host = url.substr(start);
    } else {
        host = url.substr(start, end - start);
    }
    
    // Remove port if present
    size_t portPos = host.find(':');
    if (portPos != std::string::npos) {
        host = host.substr(0, portPos);
    }
    
    return host;
}

bool URLChecks::isIPAddress(const std::string& host) {
    std::regex ipRegex(R"(^(\d{1,3}\.){3}\d{1,3}$)");
    return std::regex_match(host, ipRegex);
}

bool URLChecks::isShortenedURL(const std::string& host) {
    static const std::vector<std::string> shorteners = {
        "bit.ly", "goo.gl", "tinyurl.com", "t.co", "is.gd", "cli.gs",
        "yfrog.com", "migre.me", "ff.im", "tiny.cc", "url4.eu", "twit.ac",
        "su.pr", "twurl.nl", "snipurl.com", "short.to", "budurl.com",
        "ping.fm", "post.ly", "just.as", "bkite.com", "snipr.com",
        "fic.kr", "loopt.us", "doiop.com", "short.ie", "kl.am", "wp.me",
        "rubyurl.com", "om.ly", "to.ly", "bit.do", "t.co", "lnkd.in",
        "db.tt", "qr.ae", "adf.ly", "goo.gl", "bitly.com", "cur.lv",
        "tinyurl.com", "ow.ly", "bit.ly", "ity.im", "q.gs", "is.gd",
        "po.st", "bc.vc", "twitthis.com", "u.to", "j.mp", "buzurl.com",
        "cutt.us", "u.bb", "yourls.org", "x.co", "prettylinkpro.com",
        "scrnch.me", "filoops.info", "vzturl.com", "qr.net", "1url.com",
        "tweez.me", "v.gd", "tr.im", "link.zip.net"
    };

    for (const auto& s : shorteners) {
        if (host == s) return true;
    }
    return false;
}

} // namespace PhishingDetector
