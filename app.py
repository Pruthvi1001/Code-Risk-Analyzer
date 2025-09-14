import os
import re
import json
import shutil
import tempfile
import zipfile
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, redirect, url_for, flash
import requests

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Define regex patterns for secrets scanning
SECRET_PATTERNS = {
    'AWS Key': r'(?i)aws[_\-\s]?(?:access[_\-\s]?)?key[_\-\s]?id[\s:=]+[\'"]*([a-zA-Z0-9/+]{20,40})[\'"]*',
    'AWS Secret': r'(?i)aws[_\-\s]?(?:secret[_\-\s]?)?access[_\-\s]?key[\s:=]+[\'"]*([a-zA-Z0-9/+]{40,100})[\'"]*',
    'Generic API Key': r'(?i)api[_\-\s]?key[\s:=]+[\'"]*([a-zA-Z0-9_\-]{20,64})[\'"]*',
    'Generic Secret': r'(?i)(?:secret|token|password|passwd)[\s:=]+[\'"]*([a-zA-Z0-9_\-\.=]{8,64})[\'"]*',
    'Private Key': r'-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----'
}

# Define regex patterns for bad practices scanning
BAD_PRACTICE_PATTERNS = {
    'MD5 Usage': {
        'pattern': r'hashlib\.md5\(|from\s+hashlib\s+import\s+md5|import\s+md5',
        'recommendation': 'Use SHA-256 or stronger hashing algorithms instead of MD5.'
    },
    'Hardcoded Password': {
        'pattern': r'(?i)password\s*=\s*[\'"]((?!\{\{).{4,}?)[\'"](\s*;)?$',
        'recommendation': 'Store passwords in environment variables or a secure vault.'
    },
    'SQL Injection': {
        'pattern': r'(?i)execute\([\'"]*.*?\%.*?\+',
        'recommendation': 'Use parameterized queries to prevent SQL injection.'
    },
    'Insecure Random': {
        'pattern': r'import\s+random|from\s+random\s+import',
        'recommendation': 'Use secrets module for security-sensitive operations instead of random.'
    },
    'Debug Mode': {
        'pattern': r'(?i)debug\s*=\s*True',
        'recommendation': 'Disable debug mode in production environments.'
    }
}

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        # Check if the post request has the file part
        if 'codeFile' not in request.files:
            flash('No file part')
            return redirect(request.url)
            
        file = request.files['codeFile']
        
        # If user does not select file, browser also submits an empty part without filename
        if file.filename == '':
            flash('No selected file')
            return redirect(request.url)
            
        if file and file.filename.endswith('.zip'):
            # Create a temporary directory for extraction
            temp_dir = tempfile.mkdtemp()
            zip_path = os.path.join(temp_dir, secure_filename(file.filename))
            
            try:
                # Save the uploaded zip file
                file.save(zip_path)
                
                # Extract the zip file
                extract_dir = os.path.join(temp_dir, 'extracted')
                os.makedirs(extract_dir, exist_ok=True)
                
                with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                    zip_ref.extractall(extract_dir)
                
                # Perform scans
                secrets_results = scan_for_secrets(extract_dir)
                dependencies_results = scan_dependencies(extract_dir)
                bad_practices_results = scan_for_bad_practices(extract_dir)
                
                # Aggregate results
                scan_results = {
                    'secrets': secrets_results,
                    'dependencies': dependencies_results,
                    'bad_practices': bad_practices_results
                }
                
                # Clean up temporary files
                shutil.rmtree(temp_dir)
                
                return render_template('results.html', scan_results=scan_results)
                
            except Exception as e:
                # Clean up on error
                shutil.rmtree(temp_dir)
                flash(f'Error processing file: {str(e)}')
                return redirect(request.url)
        else:
            flash('Please upload a .zip file')
            return redirect(request.url)
            
    return render_template('index.html')

def scan_for_secrets(directory):
    """Scan files for potential secrets using regex patterns."""
    results = []
    
    for root, _, files in os.walk(directory):
        for file in files:
            # Skip binary files and common non-text files
            if file.endswith(('.jpg', '.png', '.gif', '.zip', '.pdf', '.bin')):
                continue
                
            file_path = os.path.join(root, file)
            rel_path = os.path.relpath(file_path, directory)
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.readlines()
                    
                for i, line in enumerate(content):
                    for secret_type, pattern in SECRET_PATTERNS.items():
                        matches = re.findall(pattern, line)
                        if matches:
                            for match in matches:
                                # Don't include the actual secret in the results
                                results.append({
                                    'file': rel_path,
                                    'line': i + 1,
                                    'type': secret_type,
                                    'description': f'Potential {secret_type} found'
                                })
            except Exception:
                # Skip files that can't be read as text
                continue
                
    return results

def scan_dependencies(directory):
    """Scan for vulnerable dependencies in requirements.txt files."""
    results = []
    
    # Find all requirements.txt files
    req_files = []
    for root, _, files in os.walk(directory):
        for file in files:
            if file.lower() == 'requirements.txt':
                req_files.append(os.path.join(root, file))
    
    if not req_files:
        return results
        
    # Parse requirements files and extract package info
    packages = []
    for req_file in req_files:
        try:
            with open(req_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Handle different formats: package==version, package>=version, etc.
                        parts = re.split('==|>=|<=|~=|>|<', line)
                        if len(parts) >= 2:
                            package_name = parts[0].strip()
                            version = parts[1].strip()
                            packages.append({'package': package_name, 'version': version})
        except Exception:
            continue
    
    if not packages:
        return results
        
    # Prepare batch query for OSV API
    query = {
        "queries": []
    }
    
    for pkg in packages:
        query["queries"].append({
            "package": {
                "name": pkg['package'],
                "ecosystem": "PyPI"
            },
            "version": pkg['version']
        })
    
    # Query OSV API for vulnerabilities
    try:
        response = requests.post('https://api.osv.dev/v1/querybatch', json=query)
        if response.status_code == 200:
            data = response.json()
            
            # Process results
            for i, result in enumerate(data.get('results', [])):
                if result and 'vulns' in result:
                    for vuln in result['vulns']:
                        pkg = packages[i]
                        results.append({
                            'package': pkg['package'],
                            'version': pkg['version'],
                            'vulnerability_id': vuln.get('id', 'Unknown'),
                            'severity': vuln.get('severity', [{'type': 'CVSS_V3', 'score': 'MEDIUM'}])[0].get('score', 'MEDIUM'),
                            'description': vuln.get('summary', 'No description available')
                        })
    except Exception as e:
        print(f"Error querying OSV API: {str(e)}")
    
    return results

def scan_for_bad_practices(directory):
    """Scan files for bad security practices using regex patterns."""
    results = []
    
    for root, _, files in os.walk(directory):
        for file in files:
            # Focus on code files
            if not file.endswith(('.py', '.js', '.php', '.java', '.rb', '.go', '.cs')):
                continue
                
            file_path = os.path.join(root, file)
            rel_path = os.path.relpath(file_path, directory)
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.readlines()
                    
                for i, line in enumerate(content):
                    for practice_name, practice_info in BAD_PRACTICE_PATTERNS.items():
                        if re.search(practice_info['pattern'], line):
                            results.append({
                                'file': rel_path,
                                'line': i + 1,
                                'pattern': practice_name,
                                'recommendation': practice_info['recommendation']
                            })
            except Exception:
                # Skip files that can't be read as text
                continue
                
    return results

if __name__ == '__main__':
    app.run(debug=True, port=5001)