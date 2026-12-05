"""TEST FIXTURE: a harmless paper-trading strategy with no secrets and no network calls."""


def sma(xs, n):
    return [sum(xs[i - n + 1:i + 1]) / n if i >= n - 1 else None for i in range(len(xs))]


def signal(closes, n=20):
    s = sma(closes, n)
    return [1 if m is not None and c > m else 0 for c, m in zip(closes, s)]
