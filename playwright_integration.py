#!/usr/bin/env python3
"""
Python integration for Playwright test runner.
Provides a Python interface to the Node.js Playwright test runner.
"""

import subprocess
import sys
import asyncio
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class PlaywrightPythonIntegration:
    """Python wrapper for the Playwright test runner."""
    
    def __init__(self):
        self.script_path = Path(__file__).parent / "simplified-playwright-runner.js"
    
    def check_dependencies(self):
        """Check if required dependencies are installed."""
        try:
            # Check if Node.js is available
            result = subprocess.run(['node', '--version'], 
                                  capture_output=True, text=True, timeout=5)
            if result.returncode != 0:
                raise Exception("Node.js not found")
            
            logger.info(f"✅ Node.js version: {result.stdout.strip()}")
            
            # Check if playwright is installed
            result = subprocess.run(['npm', 'list', 'playwright'], 
                                  capture_output=True, text=True, timeout=10)
            if 'playwright' not in result.stdout:
                logger.warning("⚠️ Playwright not found in dependencies")
                return False
            
            logger.info("✅ Playwright dependency found")
            return True
            
        except Exception as e:
            logger.error(f"❌ Dependency check failed: {e}")
            return False
    
    async def run_tests(self, test_type='all', hard_reset=False):
        """Run tests using the Playwright test runner."""
        
        if not self.check_dependencies():
            logger.error("❌ Missing dependencies. Please run: npm install")
            return False
        
        # Build command
        cmd = ['node', str(self.script_path)]
        
        if test_type == 'performance':
            cmd.append('--test-perf')
        else:
            cmd.append('--test')
        
        if hard_reset:
            cmd.append('--test-hard')
        
        logger.info(f"🚀 Running command: {' '.join(cmd)}")
        
        try:
            # Run the Playwright test runner
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=Path(__file__).parent
            )
            
            # Stream output in real-time
            async def stream_output(stream, prefix):
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    print(f"{prefix}{line.decode().rstrip()}")
            
            # Start streaming both stdout and stderr
            await asyncio.gather(
                stream_output(process.stdout, ""),
                stream_output(process.stderr, "[ERROR] "),
                process.wait()
            )
            
            if process.returncode == 0:
                logger.info("✅ Playwright tests completed successfully")
                return True
            else:
                logger.error(f"❌ Playwright tests failed with code {process.returncode}")
                return False
                
        except Exception as e:
            logger.error(f"❌ Failed to run Playwright tests: {e}")
            return False
    
    def install_playwright_browsers(self):
        """Install Playwright browsers."""
        logger.info("📥 Installing Playwright browsers...")
        
        try:
            result = subprocess.run([
                'npx', 'playwright', 'install', 'chromium'
            ], capture_output=True, text=True, timeout=300)  # 5 minute timeout
            
            if result.returncode == 0:
                logger.info("✅ Playwright browsers installed successfully")
                return True
            else:
                logger.error(f"❌ Browser installation failed: {result.stderr}")
                return False
                
        except subprocess.TimeoutExpired:
            logger.error("❌ Browser installation timed out")
            return False
        except Exception as e:
            logger.error(f"❌ Browser installation error: {e}")
            return False

def print_usage():
    """Print usage information."""
    print("""
🎭 Playwright Python Integration

This provides a Python interface to run Playwright-based browser tests.

Usage:
    python playwright_integration.py [options]

Options:
    --test           Run correctness tests
    --test-perf      Run performance tests
    --test-hard      Run with hard database reset  
    --install        Install Playwright browsers
    --help           Show this help

Examples:
    python playwright_integration.py --test
    python playwright_integration.py --test-perf
    python playwright_integration.py --test-hard --test
    python playwright_integration.py --install

Alternative: Use npm scripts directly:
    npm run test         # Run correctness tests
    npm run test-perf    # Run performance tests
    npm run test-hard    # Run with hard reset
    npm run test-all     # Run all test types
    """)

async def main():
    """Main entry point."""
    args = sys.argv[1:]
    
    if not args or '--help' in args:
        print_usage()
        return
    
    integration = PlaywrightPythonIntegration()
    
    if '--install' in args:
        success = integration.install_playwright_browsers()
        sys.exit(0 if success else 1)
    
    # Determine test type
    test_type = 'all'
    if '--test-perf' in args:
        test_type = 'performance'
    
    hard_reset = '--test-hard' in args or '--hard' in args
    
    # Run tests
    success = await integration.run_tests(test_type, hard_reset)
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    asyncio.run(main())
