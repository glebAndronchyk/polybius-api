class Alphabet {
    private _alphabet: string[] = []

    get alphabet() {
        return this._alphabet;
    }

    constructor();
    constructor(start: number, offset: number, include: number[], exclude: number[]);
    constructor(start?: number, offset?: number, include: number[] = [], exclude: number[] = []) {
        if (start && offset) {
            this._alphabet = Array.from({ length: offset }).map((_, i) => {
                if (exclude.includes(start + i)) return '';
                return String.fromCharCode(start + i)
            }).filter(char => char)

            this._alphabet.push(...include.map(val => String.fromCharCode(val)));
        }
    }

    concat(a: Alphabet | string[]) {
        this._alphabet = [...this._alphabet, ...(Array.isArray(a) ? a : a.alphabet)]

        return this;
    }
}

class Polybius {
    private readonly _alphabet: string[] = [];

    constructor(keyword: string, alphabet: string[]) {
        this._alphabet = this._rearrangeAlphabet(keyword, alphabet);
    }

    encode(phrase: string, out?: {
        matrix: string[][],
        encodedCoordinates: [number, number][],
    }) {
        const realOut: typeof out = out || ({} as never);

        const mtrx = this._getMatrix();
        realOut.matrix = mtrx;

        const coordinates: [number, number][] = [];
        for (let  i = 0; i < phrase.length; i++ ) {
            const char = phrase.charAt(i);

            mtrx.forEach((row, x) => {
                const idx = row.findIndex(alphabetChar => alphabetChar === char);

                if (idx < 0) return;

                coordinates.push([idx, x])
            })
        }
        if (coordinates.length !== phrase.length) throw new Error('Polybius encoding not supported');
        const resultCoordinates: number[] = [];

        coordinates.forEach(([x, y], index) => {
            resultCoordinates.splice(index, 0, x)
            resultCoordinates.push(y);
        })

        let encodedWord = "";

        for (let xi = 0; xi < resultCoordinates.length; xi += 2) {
            const yi = xi + 1;
            const char = mtrx[resultCoordinates[yi]][resultCoordinates[xi]];
            encodedWord += char;
        }

        return encodedWord;
    }

    decode(phrase: string) {
        const mtrx = this._getMatrix();

        const encodedCoordinates: number[] = [];
        for (let  i = 0; i < phrase.length; i++ ) {
            const char = phrase.charAt(i);

            mtrx.forEach((row, x) => {
                const idx = row.findIndex(alphabetChar => alphabetChar === char);

                if (idx < 0) return;

                encodedCoordinates.push(...[idx, x])
            })
        }

        const decodedCoordinates: number[] = [];

        for (let i = 0; i < phrase.length; i++) {
            decodedCoordinates.push(...[encodedCoordinates[i], encodedCoordinates[i + phrase.length]]);
        }

        let decodedWord = "";

        for (let xi = 0; xi < decodedCoordinates.length; xi += 2) {
            const yi = xi + 1;
            const char = mtrx[decodedCoordinates[yi]][decodedCoordinates[xi]];
            decodedWord += char;
        }

        return decodedWord;
    }

    private _getMatrix() {
        const sqrt = this._getSquare();
        const mtrx: string[][] = [];

        for (let i = 0; i < sqrt; i++) {
            mtrx[i] = [];
            for (let j = 0; j < sqrt; j++) {
                const index = (i * sqrt) + j;
                mtrx[i][j] = index < this._alphabet.length ? this._alphabet[index] : '';
            }
        }

        return mtrx;
    }

    private _getSquare() {
        return Math.ceil(Math.sqrt(this._alphabet.length))
    }

    private _rearrangeAlphabet(word: string, alphabet: string[]) {
        const lettersSet = new Set(word.split(''));
        const alphabetSet = new Set(alphabet);
        const hasDuplicates = lettersSet.size !== word.length;
        if (hasDuplicates) console.warn("Some of the letter are ignored")

        const wordsDiff = alphabetSet.difference(lettersSet);

        return [
            ...lettersSet,
            ...wordsDiff
        ]
    }
}

export { Polybius, Alphabet }