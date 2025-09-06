# YARA Rules Management

LitterBox runs YARA in two analysis modes using the same rules file.

## Configuration

Both static and dynamic analysis use the same YARA rules:

```yaml
static.yara:
  rules_path: ".\\Scanners\\Yara\\LitterBox.yar"
  command: "{tool_path} -s -m {rules_path} {file_path}"

dynamic.yara:
  rules_path: ".\\Scanners\\Yara\\LitterBox.yar"
  command: "{tool_path} -s -m {rules_path} {pid}"
```

## Rules File Structure

**Main File:** `.\Scanners\Yara\LitterBox.yar`

LitterBox.yar is a master include file that references all individual rule files in the Rules subdirectory:

```bash
include ".\Rules\Linux_Backdoor_Bash.yar"
include ".\Rules\Windows_Trojan_Cobalt.yar"
include ".\Rules\Technique_ProcessHollowing.yar"
include ".\Rules\Tool_Mimikatz.yar"
// ... more includes
```

## Directory Structure
```
Scanners/Yara/
├── yara64.exe
├── LitterBox.yar              # Master include file
└── Rules/                     # Individual rule files
    ├── Linux_Backdoor_Bash.yar
    ├── Windows_Trojan_Cobalt.yar
    ├── Technique_ProcessHollowing.yar
    ├── Tool_Mimikatz.yar
    └── ... (other .yar files)
```

## Adding New Rules

### Method 1: Create New Rule File
1. Create new `.yar` file in `.\Rules` directory
2. Add include statement to `LitterBox.yar`:
```bash
include ".\Rules\YourNewRules.yar"
```

### Method 2: Edit Existing Rule File
Edit any existing `.yar` file in the `.\Rules` directory

## Analysis Modes

### Static Analysis
- Scans uploaded files
- Uses `{file_path}` placeholder
- Command: `yara64.exe -s -m LitterBox.yar sample.exe`

### Dynamic Analysis  
- Scans process memory
- Uses `{pid}` placeholder
- Command: `yara64.exe -s -m LitterBox.yar 1234`

## Command Flags

- `-s` - Print string matches
- `-m` - Print metadata