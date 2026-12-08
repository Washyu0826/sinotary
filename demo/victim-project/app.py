def average(values):
    # BUG：分母多減了 1
    return sum(values) / (len(values) - 1)


if __name__ == "__main__":
    print("average([2, 4, 6]) =", average([2, 4, 6]))
