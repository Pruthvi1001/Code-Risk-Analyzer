# Code Risk Analyzer

A Flask web application that scans uploaded source code for security risks and displays an interactive dashboard of the findings.

## Features

- **Secrets Scanning**: Detects potential API keys, credentials, and other secrets in code
- **Dependency Scanning**: Identifies known vulnerabilities in Python dependencies
- **Bad Practice Detection**: Finds insecure coding patterns and practices
- **Interactive Dashboard**: Visualizes findings with charts and detailed tables

## Setup and Run

```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py
```

Then open your browser and navigate to `http://127.0.0.1:5000/`

## How It Works

1. Upload a .zip file containing your source code
2. The application extracts and scans the code for:
   - Secrets and credentials using regex patterns
   - Vulnerable dependencies by querying the OSV database
   - Bad security practices using pattern matching
3. View the results in an interactive dashboard with:
   - A summary chart showing the distribution of findings
   - Detailed tables for each category of findings

## Technologies Used

- **Backend**: Flask (Python)
- **Frontend**: Bootstrap, Chart.js
- **Security**: OSV API for vulnerability data