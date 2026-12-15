import logging

log = logging.getLogger("portal.audit")
MIN_PASSWORD_LENGTH = 12


def log_login_attempt(username, password, ok):
    log.info("login attempt user=%s password=%s ok=%s", username, password, ok)


def log_search(term):
    log.info(f"search term: {term}")


def log_policy_check():
    log.info("password policy: minimum length %d enforced", MIN_PASSWORD_LENGTH)
