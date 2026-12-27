-- Every hour the server looks for messages to the owner that still have to be sent. Without this it would read the whole log each time.
CREATE INDEX IF NOT EXISTS audit_log_notice ON audit_log(id) WHERE action = 'owner_notice';
