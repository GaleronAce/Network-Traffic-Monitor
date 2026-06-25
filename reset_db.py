import os
import sqlite3

DB_NAME = "network_logs.db"  

def reset_database():
    print(f"\n [*] Target Database: {DB_NAME}")
    
    if not os.path.exists(DB_NAME):
        print(" [!] Database file not found. Nothing to clear.")
        return

    #Confirm with the user before wiping data
    confirm = input(" [!?] Are you sure you want to wipe all logs? (Y/N): ").strip().lower()
    if confirm != 'Y':
        print(" [-] Database reset cancelled.")
        return

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()

        cursor.execute("DELETE FROM alerts;")
        

        cursor.execute("DELETE FROM sqlite_sequence WHERE name='alerts';")
        
        conn.commit()
        print("\n [✓] Database tables purged successfully!")
        print(" [✓] Dashboard metric counters reset to 0.")

    except sqlite3.Error as e:
        print(f" [×] Database error encountered: {e}")
    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    reset_database()