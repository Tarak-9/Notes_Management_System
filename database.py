import mysql.connector
db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="Tarak@2004",
    database="personal_records",
    auth_plugin='mysql_native_password'
)
def get_cursor():
    return db.cursor()
