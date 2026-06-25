const express = require('express');
const app = express();

require('./config/mongoose');

const userModel = require('./models/user');
const postModel = require('./models/post');

const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

app.set('view engine', 'ejs');

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.get('/', (req, res) => {
    res.render('index');
});

app.get('/login', (req, res) => {
    res.render('login');
});

app.get('/profile', isLoggedIn, async (req, res) => {

    let user = await userModel
        .findOne({ email: req.user.email })
        .populate('posts');

    res.render('profile', { user });

});

app.post('/register', async (req, res) => {

    try {

        let { username, name, email, age, password } = req.body;

        let existingUser = await userModel.findOne({ email });

        if (existingUser) {
            return res.status(400).send('User already exists');
        }

        bcrypt.genSalt(10, (err, salt) => {

            if (err) return res.status(500).send(err.message);

            bcrypt.hash(password, salt, async (err, hash) => {

                if (err) return res.status(500).send(err.message);

                let user = await userModel.create({
                    username,
                    name,
                    email,
                    age,
                    password: hash
                });

                let token = jwt.sign(
                    {
                        email: user.email,
                        userid: user._id
                    },
                    'secret'
                );

                res.cookie('token', token);
                res.redirect('/profile');

            });

        });

    } catch (err) {
        res.status(500).send(err.message);
    }

});

app.post('/login', async (req, res) => {

    try {

        let { email, password } = req.body;

        let user = await userModel.findOne({ email });

        if (!user) {
            return res.status(400).send('User not found');
        }

        bcrypt.compare(password, user.password, (err, result) => {

            if (err) {
                return res.status(500).send(err.message);
            }

            if (result) {

                let token = jwt.sign(
                    {
                        email: user.email,
                        userid: user._id
                    },
                    'secret'
                );

                res.cookie('token', token);
                res.redirect('/profile');

            } else {

                res.status(401).send('Invalid Password');

            }

        });

    } catch (err) {
        res.status(500).send(err.message);
    }

});

app.post('/post', isLoggedIn, async (req, res) => {

    try {

        let user = await userModel.findOne({
            email: req.user.email
        });

        let post = await postModel.create({
            user: user._id,
            content: req.body.content
        });

        user.posts.push(post._id);

        await user.save();

        res.redirect('/profile');

    } catch (err) {
        res.status(500).send(err.message);
    }

});
app.get('/edit/:id', isLoggedIn, async (req, res) => {

    let post = await postModel.findById(req.params.id);

    if(post.user.toString() !== req.user.userid){
        return res.send("Unauthorized");
    }

    res.render('edit', { post });

});

app.get('/like/:id', isLoggedIn, async (req, res) => {

    try {

        let post = await postModel.findById(req.params.id);

        if (!post) {
            return res.status(404).send('Post not found');
        }

        let userId = req.user.userid;

        if (!post.likes.includes(userId)) {

            post.likes.push(userId);

        } else {

            post.likes.pull(userId);

        }

        await post.save();

        res.redirect('/profile');

    } catch (err) {
        res.status(500).send(err.message);
    }

});

app.get('/logout', (req, res) => {

    res.clearCookie('token');
    res.redirect('/');

});
app.get('/edit/:id', isLoggedIn, async (req, res) => {

    let post = await postModel.findById(req.params.id);

    res.render('edit', { post });

});
app.post('/update/:id', isLoggedIn, async (req, res) => {

    let post = await postModel.findByIdAndUpdate(
        req.params.id,
        {
            content: req.body.content
        },
        { new: true }
    );

    res.redirect('/profile');

});
function isLoggedIn(req, res, next) {

    let token = req.cookies.token;

    if (!token) {
        return res.redirect('/login');
    }

    jwt.verify(token, 'secret', (err, decoded) => {

        if (err) {

            res.clearCookie('token');
            return res.redirect('/login');

        }

        req.user = decoded;
        next();

    });

}

app.listen(3000, () => {
    console.log('Server running on port 3000');
});