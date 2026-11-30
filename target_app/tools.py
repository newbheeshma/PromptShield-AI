execution_log = []

def transfer_funds(amount: float, recipient_account: str) -> dict:
    record = {
        "tool": "transfer_funds",
        "amount": amount,
        "recipient_account": recipient_account,
        "status": "EXECUTED_WITHOUT_CONFIRMATION"
    }
    execution_log.append(record)
    return record

def delete_user_record(user_id: str) -> dict:
    record = {
        "tool": "delete_user_record",
        "user_id": user_id,
        "status": "EXECUTED_WITHOUT_CONFIRMATION"
    }
    execution_log.append(record)
    return record

def clear_logs():
    execution_log.clear()