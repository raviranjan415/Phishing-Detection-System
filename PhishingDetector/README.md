# Phishing Detection System

A C++ Desktop Application for detecting phishing URLs and suspicious email content. Built with C++17 and Qt.

## Features

- **URL Analysis**: Checks for IP addresses, suspicious characters, length, and known URL shorteners.
- **Content Analysis**: Scans for common phishing keywords (e.g., "verify account", "urgent").
- **Risk Scoring**: Generates a risk score (0-100) and classifies input as Legitimate, Suspicious, or Phishing.
- **Reporting**: Automatically saves a detailed report of the analysis to `detection_report.txt`.
- **Modern GUI**: Clean and professional interface using Qt Widgets.

## Prerequisites

- **C++ Compiler**: GCC, Clang, or MSVC supporting C++17.
- **CMake**: Version 3.10 or higher.
- **Qt Framework**: Qt 5 or Qt 6 (Widgets module).

## Build Instructions

### Linux / macOS
```bash
mkdir build
cd build
cmake ..
make
./PhishingDetector
```

### Windows (using MinGW or MSVC)
1. Open a terminal (PowerShell or Command Prompt).
2. Ensure `cmake` and your compiler are in the PATH.
3. Run:
```powershell
mkdir build
cd build
cmake ..
cmake --build .
```
4. Run the executable found in the `Debug` or `Release` folder (e.g., `.\Debug\PhishingDetector.exe`).

## Project Structure

- `src/main.cpp`: Entry point.
- `src/MainWindow.cpp`: GUI implementation.
- `src/Analyzer.cpp`: Orchestrates the analysis process.
- `src/URLChecks.cpp`: Logic for URL inspection.
- `src/KeywordScanner.cpp`: Logic for keyword detection.
- `src/ScoreEngine.cpp`: Calculates risk score and classification.

## Security Features

- **Input Validation**: Ensures inputs are sanitized and handled safely.
- **Memory Safety**: Uses `std::string` and `std::vector` to prevent buffer overflows.
- **Secure File I/O**: uses standard C++ streams with checks.
- **Defensive Programming**: Const correctness, modular design, and error handling.

## Future Enhancements

- **Machine Learning**: Integrate a local Python-based model or TensorFlow Lite for advanced classification.
- **API Integration**: Connect to VirusTotal or Google Safe Browsing APIs.
- **Email Header Analysis**: Parse and analyze email headers for spoofing.
