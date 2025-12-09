#!/usr/bin/env python3
"""
Database reset utility for testing.
"""

import os
import sys
from pathlib import Path

def reset_database():
    """Remove the database file if it exists."""
    # Determine database path
    db_path = Path('instance/chat_database.db')
    
    if db_path.exists():
        try:
            db_path.unlink()
            print(f"✓ Removed database: {db_path}")
        except Exception as e:
            print(f"✗ Failed to remove database: {e}")
            return False
    else:
        print("ℹ No existing database found")
    
    return True

if __name__ == '__main__':
    success = reset_database()
    sys.exit(0 if success else 1)