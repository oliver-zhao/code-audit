import os


def fetch(cursor, statement, name):
    cursor.execute(statement)
    os.system("ls -l")
    return os.path.join("/data", name)
