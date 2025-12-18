# GitHub Setup Helper
import os
import subprocess

print("GitHub Setup Helper for Security Alert System")
print("=" * 50)

# Ask for GitHub username
username = input("Enter your GitHub username: ")

# Commands to run
commands = [
    f"git remote add origin https://github.com/{username}/security-alert-system.git",
    "git branch -M main",
    "git push -u origin main"
]

print(f"\nRepository will be: https://github.com/{username}/security-alert-system")
print("\nThese commands will run:")
for cmd in commands:
    print(f"{cmd}")

confirm = input("\nProceed? (y/n): ").lower()

if confirm == 'y':
    print("\nStarting GitHub setup...")
    for cmd in commands:
        print(f"\n▶️  Running: {cmd}")
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if result.returncode == 0:
            print("Success")
            if result.stdout:
                print(f"   Output: {result.stdout[:100]}")
        else:
            print(f"Error: {result.stderr}")
    print("\nSetup complete!")
    print(f"\nVisit your repository: https://github.com/{username}/security-alert-system")
else:
    print("\nManual steps:")
    print("1. Create repository at: https://github.com/new")
    print("2. Name: security-alert-system")
    print("3. Don't initialize with README")
    print("4. Run the commands above")
