# Adding Custom Scanners to LitterBox

LitterBox is a modular malware analysis tool that uses different scanners (analyzers) to examine files or processes. This guide will walk you through the process of adding your own custom scanner to the project.

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Types of Analyzers](#types-of-analyzers)
3. [Creating a New Analyzer](#creating-a-new-analyzer)
4. [Registering Your Analyzer](#registering-your-analyzer)
5. [Configuration](#configuration)
6. [Best Practices](#best-practices)
7. [Examples](#examples)

## Architecture Overview

LitterBox uses a modular architecture for its analysis capabilities:

```
app/
└── analyzers/
    ├── dynamic/        # Analyzers for running processes
    │   ├── base.py     # Base class for dynamic analyzers
    │   └── ...         # Individual dynamic analyzer implementations
    ├── static/         # Analyzers for files
    │   ├── base.py     # Base class for static analyzers
    │   └── ...         # Individual static analyzer implementations
    └── manager.py      # Manages and coordinates analyzers
```

The `AnalysisManager` in `manager.py` is responsible for initializing, running, and collecting results from all analyzer modules.

## Types of Analyzers

LitterBox supports two main types of analyzers:

1. **Static Analyzers**: Examine files without execution.
2. **Dynamic Analyzers**: Monitor running processes to detect suspicious activity.

Each type inherits from a specific base class that implements common functionality.

## Creating a New Analyzer

### Step 1: Choose the Analyzer Type

Determine whether your analyzer is static (file-based) or dynamic (process-based).

### Step 2: Create a New File

Create a new Python file in the appropriate directory:
- Static analyzers: `app/analyzers/static/your_analyzer_name.py`
- Dynamic analyzers: `app/analyzers/dynamic/your_analyzer_name.py`

### Step 3: Implement the Analyzer Class

Your analyzer should inherit from the appropriate base class and implement the required methods:

For Static Analyzers:
```python
# app/analyzers/static/your_analyzer_name.py
import subprocess
from .base import StaticAnalyzer

class YourAnalyzer(StaticAnalyzer):
    def analyze(self, file_path):
        """
        Analyze the given file and store results.
        
        Args:
            file_path (str): Path to the file to analyze
        """
        try:
            # Get configuration from the global config
            tool_config = self.config['analysis']['static']['your_analyzer_name']
            
            # Build and execute your analysis command
            command = tool_config['command'].format(
                tool_path=tool_config['tool_path'],
                file_path=file_path
                # Add any other parameters you need
            )
            
            # Execute the command
            process = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            stdout, stderr = process.communicate(timeout=tool_config.get('timeout', 300))
            
            # Parse the output
            parsed_results = self._parse_output(stdout)
            
            # Store the results
            self.results = {
                'status': 'completed' if process.returncode == 0 else 'failed',
                'scan_info': {
                    'target': file_path,
                    'tool': 'YourAnalyzer'
                },
                'findings': parsed_results,
                'errors': stderr if stderr else None
            }
            
        except Exception as e:
            self.results = {
                'status': 'error',
                'error': str(e)
            }
    
    def _parse_output(self, output):
        """
        Parse the tool output into structured data.
        
        Args:
            output (str): Raw output from your analysis tool
            
        Returns:
            dict: Structured results
        """
        # Implement your parsing logic here
        parsed_data = {}
        
        # Example parsing logic:
        # for line in output.splitlines():
        #     if "Finding:" in line:
        #         # Extract and structure the finding
        #         parsed_data['finding'] = line.split('Finding: ')[1]
        
        return parsed_data
    
    def cleanup(self):
        """Optional: Clean up any resources if needed"""
        pass
```

For Dynamic Analyzers:
```python
# app/analyzers/dynamic/your_analyzer_name.py
import subprocess
from .base import DynamicAnalyzer

class YourDynamicAnalyzer(DynamicAnalyzer):
    def analyze(self, pid):
        """
        Analyze the process with the given PID.
        
        Args:
            pid (int): Process ID to analyze
        """
        self.pid = pid  # Store the PID
        try:
            # Get configuration
            tool_config = self.config['analysis']['dynamic']['your_analyzer_name']
            
            # Build command
            command = tool_config['command'].format(
                tool_path=tool_config['tool_path'],
                pid=pid
                # Add other parameters as needed
            )
            
            # Execute command
            process = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            stdout, stderr = process.communicate(timeout=tool_config.get('timeout', 300))
            
            # Parse output
            parsed_results = self._parse_output(stdout)
            
            # Store results
            self.results = {
                'status': 'completed' if process.returncode == 0 else 'failed',
                'findings': parsed_results,
                'errors': stderr if stderr else None
            }
            
        except Exception as e:
            self.results = {
                'status': 'error',
                'error': str(e)
            }
    
    def _parse_output(self, output):
        """Parse the tool output into structured data"""
        # Implement your parsing logic
        return {}
    
    def cleanup(self):
        """
        Clean up resources if needed (e.g., stopping processes)
        """
        pass
```

### Step 4: Implement the Parser

The `_parse_output()` method should convert your tool's raw output into a structured data format that can be easily consumed by LitterBox's frontend. The exact structure depends on your analyzer's purpose, but you should aim for consistency with other analyzers.

## Registering Your Analyzer

To make LitterBox aware of your analyzer, you need to register it in the `AnalysisManager` class in `app/analyzers/manager.py`:

1. Import your analyzer class at the top of the file:

```python
from .static.your_analyzer_name import YourAnalyzer  # For static analyzers
# OR
from .dynamic.your_analyzer_name import YourDynamicAnalyzer  # For dynamic analyzers
```

2. Add your analyzer to the appropriate dictionary in the `AnalysisManager` class:

```python
# For static analyzers
STATIC_ANALYZERS = {
    'yara': YaraStaticAnalyzer,
    'checkplz': CheckPlzAnalyzer,
    'stringnalyzer': StringsAnalyzer,
    'your_analyzer_name': YourAnalyzer  # Add your analyzer here
}

# For dynamic analyzers
DYNAMIC_ANALYZERS = {
    'yara': YaraDynamicAnalyzer,
    'pe_sieve': PESieveAnalyzer,
    # ...
    'your_analyzer_name': YourDynamicAnalyzer  # Add your analyzer here
}
```

## Configuration

Your analyzer needs configuration entries in the LitterBox config file. The structure should match other analyzers:

```json
{
  "analysis": {
    "static": {
      "your_analyzer_name": {
        "enabled": true,
        "tool_path": "/path/to/your/tool",
        "command": "{tool_path} -argument1 value1 -file {file_path}",
        "timeout": 300,
        "additional_option": "value"
      }
    }
  }
}
```

OR for dynamic analyzers:

```json
{
  "analysis": {
    "dynamic": {
      "your_analyzer_name": {
        "enabled": true,
        "tool_path": "/path/to/your/tool",
        "command": "{tool_path} -pid {pid} -other_options",
        "timeout": 300,
        "additional_option": "value"
      }
    }
  }
}
```

## Best Practices

1. **Error Handling**: Always wrap your code in try-except blocks to catch and properly report errors.

2. **Resource Management**: Ensure your `cleanup()` method properly releases any resources your analyzer uses.

3. **Result Structure**: Maintain a consistent result structure that includes:
   - `status`: 'completed', 'failed', or 'error'
   - `findings`: The parsed results of your analysis
   - `errors`: Any error messages from the tool

4. **Parsing**: Create detailed parsing functions for complex outputs. Consider using regex, JSON parsing, or other appropriate methods based on your tool's output format.

5. **Documentation**: Add comments to explain what your analyzer does and how it works.

6. **Configuration**: Make your analyzer configurable through the config file rather than hardcoding values.

## Examples

### Example 1: Simple Static Analyzer

Here's a simplified example of a static analyzer that checks for specific patterns in a file:

```python
# app/analyzers/static/pattern_analyzer.py
import subprocess
import re
from .base import StaticAnalyzer

class PatternAnalyzer(StaticAnalyzer):
    def analyze(self, file_path):
        try:
            tool_config = self.config['analysis']['static']['pattern_analyzer']
            patterns = tool_config.get('patterns', [])
            
            with open(file_path, 'rb') as f:
                content = f.read().decode('utf-8', errors='ignore')
            
            findings = []
            for pattern in patterns:
                matches = re.findall(pattern, content)
                if matches:
                    findings.append({
                        'pattern': pattern,
                        'matches': matches,
                        'count': len(matches)
                    })
            
            self.results = {
                'status': 'completed',
                'scan_info': {
                    'target': file_path,
                    'patterns_checked': len(patterns)
                },
                'findings': {
                    'total_patterns_matched': len(findings),
                    'details': findings
                }
            }
            
        except Exception as e:
            self.results = {
                'status': 'error',
                'error': str(e)
            }
```

### Example 2: Dynamic Analyzer for Process Monitoring

Here's a simplified example of a dynamic analyzer that monitors process behavior:

```python
# app/analyzers/dynamic/process_monitor.py
import subprocess
import json
from .base import DynamicAnalyzer

class ProcessMonitorAnalyzer(DynamicAnalyzer):
    def analyze(self, pid):
        self.pid = pid
        try:
            tool_config = self.config['analysis']['dynamic']['process_monitor']
            command = tool_config['command'].format(
                tool_path=tool_config['tool_path'],
                pid=pid,
                duration=tool_config.get('monitor_duration', 30)
            )
            
            process = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            stdout, stderr = process.communicate(timeout=tool_config.get('timeout', 300))
            
            # Parse the JSON output (assuming the tool outputs JSON)
            try:
                parsed_results = json.loads(stdout)
            except json.JSONDecodeError:
                parsed_results = self._parse_text_output(stdout)
            
            self.results = {
                'status': 'completed' if process.returncode == 0 else 'failed',
                'findings': parsed_results,
                'errors': stderr if stderr else None
            }
            
        except Exception as e:
            self.results = {
                'status': 'error',
                'error': str(e)
            }
    
    def _parse_text_output(self, output):
        """Fallback parser for text output"""
        results = {
            'events': [],
            'summary': {
                'total_events': 0,
                'suspicious_events': 0
            }
        }
        
        # Example parsing logic:
        for line in output.splitlines():
            if line.startswith('[EVENT]'):
                event_data = line.replace('[EVENT]', '').strip()
                results['events'].append({
                    'type': 'unknown',
                    'data': event_data,
                    'timestamp': None
                })
                
                results['summary']['total_events'] += 1
                if 'suspicious' in line.lower():
                    results['summary']['suspicious_events'] += 1
        
        return results
```

By following these guidelines, you can create and integrate your own custom analyzers into the LitterBox project.
