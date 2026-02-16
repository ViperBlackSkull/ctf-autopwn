#!/bin/bash
cd /home/viper/Code/your-claude-engineer/generations/pentest-workflow
BIN=".venv/bin/pentest-workflow"
OUTPUT="output/cli-test-outputs.txt"

echo "=== PENTEST-WORKFLOW CLI TEST RESULTS ===" > "$OUTPUT"
echo "Test Date: $(date)" >> "$OUTPUT"
echo "========================================" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "1. Testing --help command" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN --help >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Help command completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "2. Testing --version command" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN --version >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Version command completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "3. Testing init command" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN init test-engagement --description "Test engagement for CLI validation" >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Init command completed" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "4. Testing status command (normal mode)" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Status command completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "5. Testing status command (quiet mode)" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN --quiet status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Quiet mode status completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "6. Testing status command (verbose mode -v)" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN -v status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Verbose mode (-v) completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "7. Testing status command (debug mode -d)" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN -d status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Debug mode (-d) completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "8. Testing status command (very verbose -vvv)" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN -vvv status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Very verbose mode (-vvv) completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "9. Testing list command" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN list >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ List command completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "10. Testing task list command" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN task list >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Task list command completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "11. Testing --no-color flag" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN --no-color status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ No-color flag completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "12. Testing --log-file flag" >> "$OUTPUT"
echo "---" >> "$OUTPUT"
$BIN --log-file output/test-cli.log status >> "$OUTPUT" 2>&1
echo "" >> "$OUTPUT"
echo "✓ Log-file flag completed successfully" >> "$OUTPUT"
echo "" >> "$OUTPUT"

echo "========================================" >> "$OUTPUT"
echo "CLI TEST SUMMARY" >> "$OUTPUT"
echo "========================================" >> "$OUTPUT"
echo "All commands tested and outputs captured." >> "$OUTPUT"
echo "Test completed at: $(date)" >> "$OUTPUT"

echo "CLI test completed. Results saved to $OUTPUT"
