
from sklearn.feature_extraction.text import TfidfVectorizer


def extract_features(text_data):
    """
    Convert email text into numerical features
    using TF-IDF.
    """

    vectorizer = TfidfVectorizer(
        max_features=5000,
        stop_words="english",
        ngram_range=(1, 2)
    )

    features = vectorizer.fit_transform(text_data)

    return features, vectorizer
