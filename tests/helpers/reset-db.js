const { spawn } = require('child_process');
const path = require('path');

/**
 * Reset database before tests if needed
 */
async function resetDatabase() {
  return new Promise((resolve, reject) => {
    console.log('Resetting database...');
    
    const process = spawn('python', [
      path.join(__dirname, '../../reset_db.py')
    ], {
      stdio: 'inherit'
    });

    process.on('close', (code) => {
      if (code === 0) {
        console.log('Database reset complete');
        resolve();
      } else {
        reject(new Error(`Database reset failed with code ${code}`));
      }
    });

    process.on('error', (err) => {
      reject(err);
    });
  });
}

module.exports = { resetDatabase };